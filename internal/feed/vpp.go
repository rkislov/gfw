package feed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	vppCatalogPath = "/feeds/v1/gfw/vpp/catalog.json"
	vppBundlePath  = "/feeds/v1/gfw/vpp/et-open.zip"
)

// VPPSnapshot fetches a candidate matching the locally pinned ET Open archive.
// Keep both URLs fixed even for authenticated responses. The caller must
// additionally check the manifest against its own policy before using it.
func (c *Client) VPPSnapshot(ctx context.Context, key, sourceSHA string) (Entry, error) {
	var empty Entry
	valid := func(s string) bool {
		_, err := hex.DecodeString(s)
		return len(s) == 64 && err == nil && strings.ToLower(s) == s
	}
	if key == "" || strings.ContainsAny(key, "\r\n") || !valid(sourceSHA) {
		return empty, errors.New("для загрузки VPP нужны ключ подписки и SHA-256 исходного ET Open")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	get := func(path, tag string, limit int64) ([]byte, http.Header, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+path, nil)
		if err != nil {
			return nil, nil, errors.New("не удалось создать запрос VPP")
		}
		req.Header.Set("X-Api-Key", key)
		req.Header.Set("User-Agent", "GFW/1")
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		return Fetch(ctx, c.http, req, limit)
	}
	for i := 0; i < 2; i++ {
		var cat struct {
			Current bool   `json:"source_current"`
			Source  string `json:"source_sha256"`
			Path    string `json:"download_path"`
			Size    int64  `json:"size_bytes"`
			Digest  string `json:"sha256"`
		}
		raw, _, err := get(vppCatalogPath, "", 256<<10)
		if err != nil {
			return empty, err
		}
		if json.Unmarshal(raw, &cat) != nil || cat.Path != vppBundlePath || !cat.Current || cat.Source != sourceSHA || !valid(cat.Digest) || cat.Size <= 0 || cat.Size > 70<<20 {
			return empty, errors.New("каталог VPP повреждён или не соответствует локальному ET Open")
		}
		tag := strconv.Quote(cat.Digest)
		raw, h, err := get(vppBundlePath, tag, cat.Size)
		if err == HTTPError(http.StatusPreconditionFailed) {
			continue
		}
		if err != nil {
			return empty, err
		}
		if h.Get("ETag") != tag || h.Get("X-Source-SHA256") != sourceSHA || int64(len(raw)) != cat.Size || fmt.Sprintf("%x", sha256.Sum256(raw)) != cat.Digest {
			return empty, errors.New("пакет VPP не соответствует каталогу")
		}
		return Entry{Name: "gfw/vpp/et-open.zip", SHA256: cat.Digest, Raw: raw}, nil
	}
	return empty, errors.New("версия VPP на сервере повторно изменилась")
}

// Package plugins implements a declarative, non-executable extension format.
// The panel only dispatches validated options to existing read-only views.
package plugins

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed examples/*.json
var bundled embed.FS

//go:embed official.pub
var OfficialKey string

type Manifest struct {
	Requires    map[string]int    `json:"requires,omitempty"`
	ID          string            `json:"id"`
	API         int               `json:"api"`
	Version     int               `json:"version"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Kind        string            `json:"kind"`
	Options     map[string]string `json:"options"`
}
type Catalog struct {
	Expires time.Time  `json:"expires"`
	Plugins []Manifest `json:"plugins"`
}
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

const Limit = 1 << 20

var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
var invalid = errors.New("недопустимый формат плагина или каталога")

func (m Manifest) Digest() string {
	data, _ := json.Marshal(m)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (m Manifest) Validate() error {
	if !idPattern.MatchString(m.ID) || m.Version < 1 || m.Version > 2147483647 || m.API != 1 || strings.TrimSpace(m.Name) == "" || len(m.Name) > 140 || len(m.Description) > 640 || len(m.Options) == 0 {
		return invalid
	}
	if len(m.Requires) > 32 {
		return invalid
	}
	for id, v := range m.Requires {
		if !idPattern.MatchString(id) || id == m.ID || v < 1 || v > 2147483647 {
			return invalid
		}
	}
	switch m.Kind {
	case "traffic":
		for k, v := range m.Options {
			switch k {
			case "kind":
				if !slices.Contains([]string{"rule", "flow", "new", "destroy", "update"}, v) {
					return invalid
				}
			case "action":
				if !slices.Contains([]string{"drop", "reject", "accept"}, v) {
					return invalid
				}
			case "direction":
				if !slices.Contains([]string{"input", "forward", "output"}, v) {
					return invalid
				}
			case "proto", "sport", "dport":
				n, e := strconv.ParseUint(v, 10, 16)
				if e != nil || n == 0 || k == "proto" && n > 255 {
					return invalid
				}
			default:
				return invalid
			}
		}
	case "report":
		allowed := map[string][]string{"mode": {"blocks", "flows"}, "minutes": {"15", "60", "1440", "10080"}, "sort": {"volume", "events"}, "limit": {"10", "25", "50"}, "field": {"src", "dst", "app", "port", "src_country", "dst_country", "rule", "in", "out"}}
		if len(m.Options) != len(allowed) {
			return invalid
		}
		for key, list := range allowed {
			if !slices.Contains(list, m.Options[key]) {
				return invalid
			}
		}
		if m.Options["mode"] == "flows" && slices.Contains([]string{"rule", "in", "out"}, m.Options["field"]) {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}
func decode(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > Limit || d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}
func Parse(raw []byte) (Manifest, error) {
	var m Manifest
	if err := decode(raw, &m); err != nil {
		return m, err
	}
	return m, m.Validate()
}
func (c Catalog) Validate(now time.Time) error {
	if !c.Expires.After(now) || c.Expires.After(now.Add(90*24*time.Hour)) || len(c.Plugins) > 256 || len(c.Plugins) == 0 {
		return invalid
	}
	seen := map[string]bool{}
	for _, m := range c.Plugins {
		if seen[m.ID] || m.Validate() != nil {
			return invalid
		}
		seen[m.ID] = true
	}
	return nil
}
func Sign(c Catalog, key ed25519.PrivateKey) ([]byte, error) {
	if err := c.Validate(time.Now()); err != nil {
		return nil, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(Envelope{b, ed25519.Sign(key, b)})
	if len(raw) > Limit {
		return nil, invalid
	}
	return raw, err
}
func Verify(raw []byte, key ed25519.PublicKey, now time.Time) (Catalog, error) {
	var e Envelope
	var c Catalog
	if len(key) != ed25519.PublicKeySize || decode(raw, &e) != nil || !ed25519.Verify(key, e.Payload, e.Signature) {
		return c, errors.New("неверная подпись каталога")
	}
	if err := decode(e.Payload, &c); err != nil {
		return Catalog{}, err
	}
	if err := c.Validate(now); err != nil {
		return Catalog{}, err
	}
	return c, nil
}
func Load(ctx context.Context, source, pub string) (Catalog, error) {
	var c Catalog
	if source == "" && pub == "" {
		entries, _ := bundled.ReadDir("examples")
		for _, entry := range entries {
			raw, _ := bundled.ReadFile("examples/" + entry.Name())
			m, err := Parse(raw)
			if err != nil {
				return Catalog{}, err
			}
			c.Plugins = append(c.Plugins, m)
		}
		return c, nil
	}
	b, err := os.ReadFile(pub)
	if err != nil {
		return c, errors.New("нет открытого ключа зеркала")
	}
	key, err := PublicKey(b)
	if err != nil {
		return c, err
	}
	return loadSource(ctx, source, key)
}
func PublicKey(b []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	pk, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := pk.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, invalid
	}
	return key, nil
}
func loadSource(ctx context.Context, source string, key ed25519.PublicKey) (Catalog, error) {
	var c Catalog
	u, err := url.Parse(source)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return c, invalid
	}
	var body io.ReadCloser
	if u.Scheme == "https" && u.Hostname() != "" {
		client := http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, "GET", source, nil)
		if err != nil {
			return c, invalid
		}
		res, err := client.Do(req)
		if err != nil {
			return c, errors.New("нет связи с зеркалом")
		}
		body = res.Body
		if res.StatusCode != 200 {
			body.Close()
			return c, errors.New("каталог недоступен")
		}
	} else if strings.HasPrefix(source, "/") {
		f, err := os.Open(source)
		if err != nil {
			return c, errors.New("каталог недоступен")
		}
		body = f
	} else {
		return c, invalid
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, Limit+1))
	if err != nil {
		return c, invalid
	}
	return Verify(raw, key, time.Now())
}

var ErrDependency = errors.New("проверьте зависимости")

// Dependencies are checked against the complete proposed installation, including upgrades.
func CheckDependencies(list []Manifest) error {
	byID := map[string]Manifest{}
	for _, m := range list {
		byID[m.ID] = m
	}
	state := map[string]int{}
	var visit func(string) error
	visit = func(id string) error {
		if state[id] == 1 {
			return fmt.Errorf("Цикл в списке плагинов, %w", ErrDependency)
		}
		if state[id] == 2 {
			return nil
		}
		state[id] = 1
		for dep, v := range byID[id].Requires {
			if byID[dep].Version < v {
				return fmt.Errorf("%s требует %s версии %d или выше, %w", id, dep, v, ErrDependency)
			}
			if err := visit(dep); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for id := range byID {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

type Source struct {
	Mode    string `json:"mode"`
	URL     string `json:"url"`
	Key     string `json:"key"`
	Minutes int    `json:"minutes"`
}

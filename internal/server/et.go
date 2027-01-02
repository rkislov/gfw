package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/vpncred"
)

const etBudget = 15 * time.Minute

type etCache struct {
	Summary *ids.Catalog
	Key     string
	PT      []byte
	Archive []byte
	Updated time.Time
}
type etManager struct {
	mu     sync.Mutex
	vault  *vpncred.Vault
	client *http.Client
}
type etStatus struct {
	Catalog *ids.Catalog `json:"catalog,omitempty"`
	Updated time.Time    `json:"updated_at"`
	HasKey  bool         `json:"has_key"`
	Update  idsUpdate    `json:"update"`
}

var oinkCode = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

func (m *etManager) load(source string) (etCache, error) {
	var data etCache
	if !ids.ValidSource(source) {
		return data, errors.New("Неизвестный источник ET")
	}
	err := m.vault.GetArchive(source, &data)
	if errors.Is(err, fs.ErrNotExist) {
		return etCache{}, nil
	}
	if err != nil {
		return etCache{}, errors.New("Не удалось прочитать сохранённый архив ET")
	}
	return data, nil
}

func (m *etManager) download(ctx context.Context, source, key string, withPT bool) (etCache, *ids.Catalog, error) {
	if !m.mu.TryLock() {
		return etCache{}, nil, errors.New("Уже идёт обновление ET")
	}
	defer m.mu.Unlock()
	var empty etCache
	data, err := m.load(source)
	if err != nil {
		return empty, nil, err
	}
	url := "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
	if source == "et-pro" {
		if key != "" {
			data.Key = key
		}
		if !oinkCode.MatchString(data.Key) {
			return empty, nil, errors.New("Введите ключ ET Pro")
		}
		url = "https://rules.emergingthreatspro.com/" + data.Key + "/suricata-7.0.3/etpro.rules.tar.gz"
	} else if key != "" {
		return empty, nil, errors.New("Ключ нужен только для ET Pro")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return empty, nil, errors.New("Не удалось создать запрос ET")
	}
	req.Header.Set("Accept-Encoding", "identity")
	ctx, cancel := context.WithTimeout(ctx, etBudget)
	defer cancel()
	raw, _, err := feed.Fetch(ctx, m.client, req, ids.MaxArchive)
	if err != nil {
		return empty, nil, fmt.Errorf("ET: %w", err)
	}
	var pt []byte
	if withPT {
		// No ET credentials or customer identifiers on this independent request.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ptrules.com/files/ptopen.rules.tar.gz", nil)
		if err != nil {
			return empty, nil, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		pt, _, err = feed.Fetch(ctx, m.client, req, 2<<20)
		if err != nil || len(pt) == 0 {
			return empty, nil, errors.New("PT Rules: загрузка не удалась, предыдущий снимок сохранён")
		}
	}
	cat, err := ids.WithPT(source, raw, pt)
	if err != nil {
		return empty, nil, errors.New("ET: нет активных правил или некорректный архив")
	}
	data.PT = pt
	data.Summary = cat
	data.Archive = raw
	data.Updated = time.Now().UTC()
	if err = m.vault.Put(source, data); err != nil {
		return empty, nil, errors.New("Не удалось сохранить каталог ET")
	}
	return data, cat, nil
}
func (s *Server) etCatalog(w http.ResponseWriter, r *http.Request) {
	if s.feed == nil {
		feedUnavailable(w, r)
		return
	}
	m := s.feed.et
	source := r.URL.Query().Get("source")
	if !ids.ValidSource(source) {
		fail(w, 400, "Выберите ET Open или ET Pro")
		return
	}
	var data etCache
	var cat *ids.Catalog
	var err error
	if r.Method == "POST" {
		var in struct {
			Key string `json:"key"`
			PT  bool   `json:"pt"`
		}
		if decode(w, r, &in) != nil {
			fail(w, 400, "Проверьте параметры подписки")
			return
		}
		if err = s.Store.LogAudit(r.Context(), "ids.catalog."+source, 0); err != nil {
			s.internal(w, err)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(etBudget + time.Minute))
		data, cat, err = m.download(r.Context(), source, in.Key, in.PT)
	} else {
		data, err = m.load(source)
		cat = data.Summary
		if err == nil && cat == nil && len(data.Archive) > 0 {
			cat, err = ids.WithPT(source, data.Archive, data.PT)
		}
	}
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	var u idsUpdate
	_ = m.vault.Get("ids-update", &u)
	respond(w, 200, etStatus{cat, data.Updated, data.Key != "", u})
}

// Only a previously pinned snapshot or a server-downloaded archive may supply rules.
func (s *Server) resolveET(selection, old *ids.Subscription) (*ids.Subscription, error) {
	if selection == nil {
		return old, nil
	}
	if selection.Source == "" {
		return nil, nil
	}
	same := old != nil && old.Source == selection.Source && old.Digest == selection.Digest && maps.Equal(old.Categories, selection.Categories)
	// Rebuild legacy selections only from the identical cached archive. Keep
	// offline pins usable even when the catalog has moved on.
	if same && (old.Dependencies != nil || s.feed == nil) {
		return old, nil
	}
	if s.feed == nil {
		return nil, errors.New("Хранилище подписок недоступно")
	}
	data, err := s.feed.et.load(selection.Source)
	if same && err != nil {
		return old, nil
	}
	if err != nil {
		return nil, err
	}
	cat, err := ids.WithPT(selection.Source, data.Archive, data.PT)
	if err != nil || cat.Digest != selection.Digest {
		if same {
			return old, nil
		}
		return nil, errors.New("Загрузите актуальный каталог ET и проверьте категории")
	}
	return cat.Pin(selection.Categories)
}

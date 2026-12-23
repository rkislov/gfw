package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/plugins"
)

const officialMirror = "https://rkislov.github.io/gfw/plugins/v1/index.json"

type mirrorState struct {
	sync.Mutex
	source    plugins.Source
	path, key string
	checked   time.Time
	catalog   plugins.Catalog
	problem   string
}

func fetchCatalog(ctx context.Context, c plugins.Source, path, key string) (plugins.Catalog, error) {
	switch c.Mode {
	case "system":
		return plugins.Load(ctx, path, key)
	case "builtin":
		return plugins.Load(ctx, "", "")
	case "official":
		c.URL, c.Key = officialMirror, plugins.OfficialKey
	case "custom":
	default:
		return plugins.Catalog{}, errors.New("неизвестный источник")
	}
	pub, e := plugins.PublicKey([]byte(c.Key))
	if e != nil {
		return plugins.Catalog{}, errors.New("нужен открытый ключ зеркала Ed25519 PEM")
	}
	data, e := readAddressURL(ctx, c.URL)
	if e != nil {
		return plugins.Catalog{}, e
	}
	return plugins.Verify(data, pub, time.Now())
}
func (s *Server) setMirror(w http.ResponseWriter, r *http.Request) {
	var c plugins.Source
	if decode(w, r, &c) != nil || c.Minutes < 5 || c.Minutes > 10080 || len(c.Key) > 512 || len(c.URL) > 2048 {
		fail(w, 422, "Интервал от 5 до 10080 минут")
		return
	}
	if c.Mode != "custom" {
		c.Key = ""
		c.URL = ""
	}
	m := &s.mirror
	m.Lock()
	defer m.Unlock()
	path, key := os.Getenv("GFW_PLUGIN_MIRROR"), os.Getenv("GFW_PLUGIN_PUBLIC_KEY")
	cat, e := fetchCatalog(r.Context(), c, path, key)
	if e != nil {
		fail(w, 422, e.Error())
		return
	}
	if e = s.Store.SavePluginSource(r.Context(), requestIdentity(r).Name, c); e != nil {
		s.internal(w, e)
		return
	}
	m.source, m.path, m.key, m.checked, m.catalog, m.problem = c, path, key, time.Now(), cat, ""
	respond(w, 200, map[string]bool{"ok": true})
}

// Caller holds the mirror lock through installation so a trust change cannot race it.
func (s *Server) refreshMirror(ctx context.Context, force bool) error {
	m := &s.mirror
	c, e := s.Store.PluginSource(ctx)
	if e != nil {
		return e
	}
	path, key := os.Getenv("GFW_PLUGIN_MIRROR"), os.Getenv("GFW_PLUGIN_PUBLIC_KEY")
	if m.source != c || m.path != path || m.key != key {
		m.source, m.path, m.key, m.checked, m.catalog = c, path, key, time.Time{}, plugins.Catalog{}
	}
	if !m.catalog.Expires.IsZero() && !m.catalog.Expires.After(time.Now()) {
		m.catalog = plugins.Catalog{}
		force = true
	}
	if !force && time.Since(m.checked) < time.Duration(c.Minutes)*time.Minute {
		return nil
	}
	cat, e := fetchCatalog(ctx, c, path, key)
	m.checked = time.Now()
	if e != nil {
		m.problem = e.Error()
		if !m.catalog.Expires.After(m.checked) {
			m.catalog = plugins.Catalog{}
		}
		return nil
	}
	m.catalog, m.problem = cat, ""
	return nil
}
func (s *Server) RunMirrors(ctx context.Context) {
	timer := time.NewTicker(time.Minute)
	defer timer.Stop()
	for {
		s.mirror.Lock()
		_ = s.refreshMirror(ctx, false)
		s.mirror.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (m *mirrorState) health(now time.Time) monitor.Check {
	const id = "plugin-mirror"
	const title = "Каталог плагинов"
	if !m.TryLock() {
		return monitor.Check{ID: id, Name: title, State: "unknown", Detail: "Проверка каталога"}
	}
	defer m.Unlock()
	if m.checked.IsZero() {
		return monitor.Check{ID: id, Name: title, State: "unknown", Detail: "Ожидается первая проверка"}
	}
	if m.problem != "" {
		return monitor.Probe(id, title, true, false, "Не удалось проверить обновление. Проверьте подключение и ключ зеркала")
	}
	if m.catalog.Expires.IsZero() {
		return monitor.Probe(id, title, false, true, "")
	}
	return monitor.Probe(id, title, true, m.catalog.Expires.After(now.Add(7*24*time.Hour)), "Подпись действует до "+m.catalog.Expires.UTC().Format("2006-01-02 15:04 UTC"))
}

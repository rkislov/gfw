package server

import (
	"errors"
	"github.com/rkislov/gfw/internal/plugins"
	"net/http"
)

type pluginRow struct {
	plugins.Manifest
	Digest string `json:"digest"`
}

func pluginRows(ms []plugins.Manifest) []pluginRow {
	out := make([]pluginRow, 0, len(ms))
	for _, m := range ms {
		out = append(out, pluginRow{m, m.Digest()})
	}
	return out
}
func (s *Server) plugins(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	m := &s.mirror
	m.Lock()
	defer m.Unlock()
	if r.Method != "DELETE" {
		if err := s.refreshMirror(ctx, r.Method == "POST"); err != nil {
			s.internal(w, err)
			return
		}
	}
	if r.Method == "GET" || r.Method == "POST" {
		installed, err := s.Store.Installed(ctx)
		if err != nil {
			s.internal(w, err)
			return
		}
		catalog, message := m.catalog, m.problem
		external := m.source.Mode == "custom" || m.source.Mode == "official" || m.source.Mode == "system" && (m.path != "" || m.key != "")
		respond(w, 200, map[string]any{"installed": pluginRows(installed), "available": pluginRows(catalog.Plugins), "external": external, "source": m.source, "checked": m.checked, "expires": catalog.Expires, "error": message})
		return
	}
	var in struct {
		ID       string `json:"id"`
		Previous string `json:"previous"`
		Digest   string `json:"digest"`
	}
	if decode(w, r, &in) != nil {
		fail(w, 400, "Некорректный запрос")
		return
	}
	var selected *plugins.Manifest
	if r.Method == "PUT" {
		cat := m.catalog
		if m.problem != "" && len(cat.Plugins) == 0 {
			fail(w, 503, m.problem)
			return
		}
		for _, m := range cat.Plugins {
			if m.ID == in.ID && m.Digest() == in.Digest {
				selected = &m
				break
			}
		}
		if selected == nil {
			fail(w, 409, "Обновите каталог плагинов")
			return
		}
	}
	if err := s.Store.SetPlugin(ctx, requestIdentity(r).Name, in.ID, in.Previous, selected); err != nil {
		if errors.Is(err, plugins.ErrDependency) {
			fail(w, 409, err.Error())
			return
		}
		fail(w, 409, "Не удалось изменить плагин. Проверьте версию и обновите список")
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

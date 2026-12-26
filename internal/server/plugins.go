package server

import (
	"errors"
	"github.com/rkislov/gfw/internal/plugins"
	"github.com/rkislov/gfw/internal/store"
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
	type approval struct {
		Digest   string `json:"digest"`
		Previous string `json:"previous"`
	}
	var in struct {
		Dependencies map[string]approval `json:"dependencies,omitempty"`
		ID           string              `json:"id"`
		Previous     string              `json:"previous"`
		Digest       string              `json:"digest"`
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
	changes := []store.PluginChange{{ID: in.ID, Previous: in.Previous, Manifest: selected}}
	if len(in.Dependencies) > 0 {
		if selected == nil || len(in.Dependencies) > 255 {
			fail(w, 400, "Некорректный набор зависимостей")
			return
		}
		// Only install explicitly approved, reachable manifests from the same
		// verified catalog. The store rechecks the final dependency graph.
		for i := 0; i < len(changes); i++ {
			for dep, minVersion := range changes[i].Manifest.Requires {
				consent, ok := in.Dependencies[dep]
				if !ok || dep == in.ID {
					continue
				}
				for _, candidate := range m.catalog.Plugins {
					if candidate.ID == dep && candidate.Version >= minVersion && candidate.Digest() == consent.Digest {
						changes = append(changes, store.PluginChange{ID: dep, Previous: consent.Previous, Manifest: &candidate})
						delete(in.Dependencies, dep)
						break
					}
				}
			}
		}
		if len(in.Dependencies) > 0 {
			fail(w, 409, "Состав зависимостей изменился. Обновите каталог")
			return
		}
	}
	if err := s.Store.SetPlugins(ctx, requestIdentity(r).Name, changes); err != nil {
		if errors.Is(err, plugins.ErrDependency) {
			fail(w, 409, err.Error())
			return
		}
		fail(w, 409, "Не удалось изменить плагин. Проверьте версию и обновите список")
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

package server

import (
	"github.com/rkislov/gfw/internal/plugins"
	"net/http"
	"os"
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
	source, key := os.Getenv("GFW_PLUGIN_MIRROR"), os.Getenv("GFW_PLUGIN_PUBLIC_KEY")
	if r.Method == "GET" {
		installed, err := s.Store.Installed(ctx)
		if err != nil {
			s.internal(w, err)
			return
		}
		catalog, err := plugins.Load(ctx, source, key)
		message := ""
		if err != nil {
			message = err.Error()
		}
		respond(w, 200, map[string]any{"installed": pluginRows(installed), "available": pluginRows(catalog.Plugins), "external": source != "" || key != "", "expires": catalog.Expires, "error": message})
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
		cat, err := plugins.Load(ctx, source, key)
		if err != nil {
			fail(w, 503, err.Error())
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
		fail(w, 409, "Не удалось изменить плагин. Проверьте версию и обновите список")
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

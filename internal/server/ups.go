package server

import (
	"net/http"

	"github.com/rkislov/gfw/internal/plugins"
)

func (s *Server) ups(w http.ResponseWriter, r *http.Request) {
	if !plugins.UPSInstalled() {
		fail(w, 409, "установите системный плагин ИБП")
		return
	}
	s.upsSettings(w, r)
}

func (s *Server) upsSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "PUT" {
		var cfg plugins.UPS
		if decode(w, r, &cfg) != nil || !cfg.Valid() {
			fail(w, 400, "Укажите частный или локальный IP и имя ИБП до 63 символов латиницей без пробелов")
			return
		}
		if err := s.Store.SaveUPS(r.Context(), requestIdentity(r).Name, cfg); err != nil {
			s.internal(w, err)
			return
		}
		respond(w, 200, cfg)
		return
	}
	cfg, err := s.Store.UPS(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	if r.URL.Path == "/api/v1/plugins/nut/status" {
		data, err := cfg.Read(r.Context())
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		respond(w, 200, data)
		return
	}
	respond(w, 200, cfg)
}

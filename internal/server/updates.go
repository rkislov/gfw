package server

import (
	"io"
	"net/http"
	"strings"
)

func (s *Server) updateRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/updates/state", s.updateRequest)
	api.HandleFunc("GET /api/v1/updates/plugins", s.updateRequest)
	for _, name := range []string{"plugins/install", "plugins/remove", "plugins/upgrade", "check", "install", "confirm", "rollback"} {
		api.HandleFunc("POST /api/v1/updates/"+name, s.updateRequest)
	}
}
func (s *Server) updateRequest(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		fail(w, 503, "Центр обновлений доступен в пакетной установке GFW")
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/v1/updates/")
	actor := requestIdentity(r).Name
	if r.Method == "POST" {
		if err := s.Store.LogAuditActor(r.Context(), actor, "update."+action+".request", 0); err != nil {
			s.internal(w, err)
			return
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://update/"+action, http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		s.internal(w, err)
		return
	}
	req.Header.Set("X-GFW-Actor", actor)
	req.Header.Set("X-GFW-Version", version)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.updates.Do(req)
	if err != nil {
		fail(w, 503, "Проверьте службу gfw-update.service")
		return
	}
	defer resp.Body.Close()
	if r.Method == "POST" {
		result := ".accepted"
		if resp.StatusCode >= 400 {
			result = ".failed"
		}
		_ = s.Store.LogAuditActor(r.Context(), actor, "update."+action+result, 0)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

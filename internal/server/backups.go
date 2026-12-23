package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/backup"
)

func (s *Server) EnableBackups(socket string) { s.backups = controlClient(socket) }
func (s *Server) EnableUpdates(socket string) { s.updates = controlClient(socket) }
func controlClient(socket string) *http.Client {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	}}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func (s *Server) backupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/backups/state", s.backupRequest)
	for _, name := range []string{"create", "import", "schedule", "download", "delete", "verify", "restore", "confirm", "rollback"} {
		mux.HandleFunc("POST /api/v1/backups/"+name, s.backupRequest)
	}
}
func (s *Server) backupRequest(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil {
		fail(w, 503, "Служба резервирования недоступна на этом узле")
		return
	}
	actor := requestIdentity(r).Name
	action := strings.TrimPrefix(r.URL.Path, "/api/v1/backups/")
	if r.Method == "POST" {
		if err := s.Store.LogAuditActor(r.Context(), actor, "backup."+action+".request", 0); err != nil {
			s.internal(w, err)
			return
		}
	}
	limit := int64(8192)
	if action == "import" {
		limit = backup.MaxArchive + (64 << 10)
	}
	if r.ContentLength > limit {
		fail(w, 413, "Слишком большой архив или запрос")
		return
	}
	if action == "import" || action == "download" || action == "create" || action == "verify" || action == "restore" {
		control := http.NewResponseController(w)
		_ = control.SetReadDeadline(time.Now().Add(100 * time.Second))
		_ = control.SetWriteDeadline(time.Now().Add(130 * time.Second))
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://backup/"+action, http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		s.internal(w, err)
		return
	}
	req.Header.Set("X-GFW-Actor", actor)
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	resp, err := s.backups.Do(req)
	if err != nil {
		fail(w, 503, "Служба резервирования не отвечает. Проверьте gfw-backup.service")
		return
	}
	defer resp.Body.Close()
	if r.Method == "POST" {
		result := ".accepted"
		if resp.StatusCode >= 400 {
			result = ".failed"
		}
		_ = s.Store.LogAuditActor(r.Context(), actor, "backup."+action+result, 0)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	if action == "download" {
		w.Header().Set("Content-Disposition", resp.Header.Get("Content-Disposition"))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, backup.MaxArchive))
}

type changeResponse struct {
	http.ResponseWriter
	code int
}

func (w *changeResponse) WriteHeader(code int)        { w.code = code; w.ResponseWriter.WriteHeader(code) }
func (w *changeResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func configModule(r *http.Request) string {
	if r.Method != "POST" && r.Method != "PUT" && r.Method != "DELETE" {
		return ""
	}
	p := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	module, _, _ := strings.Cut(p, "/")
	if r.Method == "POST" {
		switch path.Base(p) {
		case "test", "check", "plan", "scan", "export", "validate", "address-source", "diagnose", "begin":
			return ""
		}
	}
	switch module {
	case "access":
		if r.URL.Path == "/api/v1/access/roles" {
			return "users"
		}
	case "plugins", "config", "changes", "network", "pki", "services", "wireguard", "openvpn", "ipsec", "ids", "xdp", "feed", "fess", "sysctl", "users", "monitor", "siem", "traffic", "portal":
		return module
	}
	return ""
}

// Notify the independent service only after a successful configuration request.
func (s *Server) watchChanges(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		module := configModule(r)
		if module != "" && s.updates != nil {
			if _, err := os.Stat("/run/gfw-update/locked"); err == nil {
				fail(w, 409, "Подтвердите обновление или дождитесь отката")
				return
			}
		}
		if s.backups == nil || module == "" {
			next.ServeHTTP(w, r)
			return
		}
		cw := &changeResponse{w, 200}
		next.ServeHTTP(cw, r)
		if cw.code >= 300 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://backup/changed", strings.NewReader("{}"))
		req.Header.Set("X-GFW-Actor", requestIdentity(r).Name)

		req.Header.Set("X-GFW-Module", module)
		if resp, e := s.backups.Do(req); e == nil {
			resp.Body.Close()
		}
	})
}

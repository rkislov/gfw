package server

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/identity"
)

// Match exact API operations. Delegation never implies access to configuration,
// session administration, credentials or other users' personal profiles.
var operatorRights = map[string][]string{
	"readiness": {"GET /readiness"},
	"security":  {"GET /security/events", "GET /ids/alerts", "GET /services/dns-logs", "GET /traffic/events", "GET /xdp/state"},
	"traffic":   {"GET /traffic/events", "GET /traffic/activity"},
	"analytics": {"GET /traffic/report", "GET /traffic/geoip", "GET /traffic/vpn-volume"},
	"geoUpdate": {"POST /traffic/geoip", "PUT /traffic/geoip"},
	"journal":   {"GET /audit"},
}

func (s *Server) rights(r *http.Request, u identity.User) []string {
	if u.Role != "user" || u.Revision == 0 || s.identity == nil {
		return nil
	}
	rights, err := s.identity.Rights(r.Context(), u.Name)
	if err != nil {
		return nil
	}
	return rights
}
func (s *Server) delegated(r *http.Request, u identity.User) bool {
	op := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1")
	for _, key := range s.rights(r, u) {
		if slices.Contains(operatorRights[key], op) {
			return true
		}
	}
	return false
}
func (s *Server) accessRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/access/roles", func(w http.ResponseWriter, r *http.Request) {
		if !s.identityReady(w) {
			return
		}
		roles, err := s.identity.Roles(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		respond(w, 200, roles)
	})
	for _, method := range []string{"PUT", "DELETE"} {
		api.HandleFunc(method+" /api/v1/access/roles", s.changeRole)
	}
	api.HandleFunc("GET /api/v1/access/sessions", s.listSessions)
	api.HandleFunc("POST /api/v1/access/sessions/revoke", s.revokeSession)
}

func (s *Server) changeRole(w http.ResponseWriter, r *http.Request) {
	if !s.identityReady(w) {
		return
	}
	var role identity.Role
	if decode(w, r, &role) != nil {
		fail(w, 400, "Проверьте формат роли")
		return
	}
	for _, key := range role.Rights {
		if _, ok := operatorRights[key]; !ok || key == "geoUpdate" && !slices.Contains(role.Rights, "analytics") {
			fail(w, 422, "Проверьте права роли. Для управления GeoIP нужна аналитика")
			return
		}
	}
	remove := r.Method == "DELETE"
	if err := s.identity.ChangeRole(r.Context(), role, remove); err != nil {
		fail(w, 409, err.Error())
		return
	}
	action := "access.role.delete:" + role.Name
	if !remove {
		action = "access.role.save:" + role.Name + " [" + strings.Join(role.Rights, ",") + "] " + strings.Join(role.Members, ",")
	}
	if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, action, 0); err != nil {
		s.internal(w, err)
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("gfw_session")
	list := []map[string]any{}
	s.mu.Lock()
	for id, ss := range s.sessions {
		if time.Now().After(ss.Expires) {
			delete(s.sessions, id)
			continue
		}
		list = append(list, map[string]any{"ref": ss.Ref, "user": ss.User.Name, "started": ss.Started, "seen": ss.LastSeen, "current": c != nil && id == c.Value})
	}
	s.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, list)
}
func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ref string `json:"ref"`
	}
	if decode(w, r, &in) != nil || in.Ref == "" {
		fail(w, 400, "Выберите сеанс")
		return
	}
	c, _ := r.Cookie("gfw_session")
	user := ""
	s.mu.Lock()
	for id, ss := range s.sessions {
		if ss.Ref == in.Ref && (c == nil || id != c.Value) {
			user = ss.User.Name
			delete(s.sessions, id)
			break
		}
	}
	s.mu.Unlock()
	if user == "" {
		fail(w, 409, "Нельзя завершить текущий или уже закрытый сеанс")
		return
	}
	if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "access.session.revoke:"+user, 0); err != nil {
		s.internal(w, err)
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

// New portal operations require explicit review before delegation.
func personalOperation(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v1/auth/me", "POST /api/v1/auth/logout", "GET /api/v1/portal", "POST /api/v1/portal/export", "POST /api/v1/portal/totp/begin", "POST /api/v1/portal/totp/confirm":
		return true
	}
	return false
}

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/web"
)

type portalLease struct {
	User      string    `json:"user"`
	Refreshed time.Time `json:"-"`
	Revision  int64     `json:"-"`
	Until     time.Time `json:"until"`
}

func portalIP(r *http.Request) string {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || r.TLS == nil || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
		return ""
	}
	ip := addr.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return ""
	}
	for _, p := range portalNetworks() {
		if p.Contains(ip) {
			return ip.String()
		}
	}
	return ""
}

func portalNetworks() []netip.Prefix {
	var out []netip.Prefix
	for _, v := range strings.Split(os.Getenv("GFW_PORTAL_NETWORKS"), ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil && p.Bits() > 0 && p.Masked() == p && !p.Addr().Is4In6() {
			out = append(out, p)
		}
	}
	return out
}
func (s *Server) updatePortal(ctx context.Context) (map[string]string, error) {
	rows := make([]agent.PortalClient, 0, len(s.clients))
	for ip, l := range s.clients {
		u, e := s.identity.User(ctx, l.User)
		if e != nil || u.Disabled || u.Revision != l.Revision || !time.Now().Before(l.Until) {
			delete(s.clients, ip)
			continue
		}
		row := agent.PortalClient{User: u.Name, IP: ip}
		for _, g := range u.Grants {
			if group, ok := strings.CutPrefix(g, "group:"); ok {
				row.Groups = append(row.Groups, group)
			}
		}
		rows = append(rows, row)
	}
	var accepted map[string]string
	err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/portal", rows, &accepted)
	if err == nil {
		for ip, l := range s.clients {
			if accepted[ip] != l.User {
				delete(s.clients, ip)
			} else {
				l.Refreshed = time.Now()
				s.clients[ip] = l
			}
		}
	}
	return accepted, err
}
func (s *Server) RunPortal(ctx context.Context) {
	if os.Getenv("GFW_PORTAL_NETWORKS") == "" {
		return
	}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.portalMu.Lock()
			if len(s.clients) > 0 {
				c, cancel := context.WithTimeout(ctx, 5*time.Second)
				_, _ = s.updatePortal(c)
				cancel()
			}
			s.portalMu.Unlock()
		}
	}
}
func (s *Server) captiveRoutes(mux, api *http.ServeMux) {
	mux.HandleFunc("GET /capport", func(w http.ResponseWriter, r *http.Request) {
		ip := portalIP(r)
		u, err := url.Parse(os.Getenv("GFW_PORTAL_URL"))
		if ip == "" || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "/connect" || u.RawQuery != "" || u.Fragment != "" || u.Host != r.Host {
			http.NotFound(w, r)
			return
		}
		s.portalMu.Lock()
		l := s.clients[ip]
		s.portalMu.Unlock()
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "application/captive+json")
		json.NewEncoder(w).Encode(map[string]any{"captive": !time.Now().Before(l.Until) || time.Since(l.Refreshed) >= 45*time.Second, "user-portal-url": u.String()})
	})
	mux.HandleFunc("GET /connect", func(w http.ResponseWriter, r *http.Request) {
		if portalIP(r) == "" {
			http.NotFound(w, r)
			return
		}
		data, _ := web.Assets.ReadFile("assets/connect.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})
	mux.HandleFunc("POST /connect", func(w http.ResponseWriter, r *http.Request) {
		ip := portalIP(r)
		if ip == "" || s.identity == nil || s.AgentSocket == "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host {
			http.NotFound(w, r)
			return
		}
		var in struct {
			Username, Password, Code string
			Logout                   bool
		}
		if decode(w, r, &in) != nil {
			fail(w, 400, "Проверьте поля")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		var u identity.User
		if !in.Logout {
			var e error
			u, e = s.identity.Authenticate(ctx, in.Username, in.Password, in.Code, identity.Method{}, "", true)
			if e != nil {
				identityError(w, e)
				return
			}
			if u.DefaultPassword {
				fail(w, 403, "Смените начальный пароль")
				return
			}
		}
		s.portalMu.Lock()
		defer s.portalMu.Unlock()
		if s.clients == nil {
			s.clients = map[string]portalLease{}
		}
		if in.Logout {
			u.Name = s.clients[ip].User
			delete(s.clients, ip)
		} else {
			if _, ok := s.clients[ip]; !ok && len(s.clients) >= 256 {
				fail(w, 429, "Лимит клиентов портала")
				return
			}
			s.clients[ip] = portalLease{User: u.Name, Revision: u.Revision, Until: time.Now().Add(30 * time.Minute)}
		}
		users, err := s.updatePortal(ctx)
		if err != nil {
			delete(s.clients, ip)
			fail(w, 503, "Не удалось обновить МСЭ. Дождитесь подтверждения политики.")
			return
		}
		if !in.Logout && users[ip] != u.Name {
			fail(w, 403, "Нет активных правил для ваших групп")
			return
		}
		action := "portal.login."
		if in.Logout {
			action = "portal.logout."
		}
		_ = s.Store.LogAuditActor(ctx, u.Name, action+ip, 0)
		respond(w, 200, map[string]any{"ip": ip, "lease": s.clients[ip]})
	})
	api.HandleFunc("GET /api/v1/access/clients", func(w http.ResponseWriter, r *http.Request) {
		if requestIdentity(r).Role != "admin" {
			fail(w, 403, "Требуется администратор")
			return
		}
		s.portalMu.Lock()
		active := make(map[string]portalLease)
		for ip, l := range s.clients {
			if time.Now().Before(l.Until) && time.Since(l.Refreshed) < 45*time.Second {
				active[ip] = l
			}
		}
		s.portalMu.Unlock()
		respond(w, 200, map[string]any{"networks": os.Getenv("GFW_PORTAL_NETWORKS"), "clients": active})
	})
}

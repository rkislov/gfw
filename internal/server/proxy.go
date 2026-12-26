package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

func (s *Server) proxyRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/proxies/{engine}", s.proxyService)
	api.HandleFunc("POST /api/v1/proxies/{engine}/{action}", s.proxyService)
}

// Both socket names and the operations are fixed. No system commands, paths or
// native proxy directives are accepted from the browser.
func (s *Server) proxyService(w http.ResponseWriter, r *http.Request) {
	engine, action := r.PathValue("engine"), r.PathValue("action")
	if r.Method == "GET" {
		action = "state"
	}
	if !proxy.ValidEngine(engine) || (!proxy.ValidAction(action) && action != "preview") {
		fail(w, 404, "неизвестный пакет или действие")
		return
	}
	var input proxy.Request
	if action != "state" {
		if decode(w, r, &input) != nil || len(input.Revision) > 64 {
			fail(w, 400, "проверьте параметры")
			return
		}
		if action == "preview" {
			text, err := input.Config.Render(engine)
			if err != nil {
				fail(w, 422, err.Error())
				return
			}
			respond(w, 200, map[string]string{"text": text})
			return
		}
		if action == "apply" || action == "check" {
			if err := input.Config.Validate(engine); err != nil {
				fail(w, 422, err.Error())
				return
			}
		}
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "proxy."+engine+"."+action+".request", 0); err != nil {
			s.internal(w, err)
			return
		}
	}
	body, _ := json.Marshal(input)
	req, err := http.NewRequestWithContext(r.Context(), "POST", "http://proxy/"+action, bytes.NewReader(body))
	if err != nil {
		s.internal(w, err)
		return
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", "/run/gfw-"+engine+".sock")
	}}
	client := http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		fail(w, 503, "Служба недоступна. Проверьте установку gfw-"+engine+" и состояние её службы и сокета systemd")
		return
	}
	defer res.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, res.Body, 512<<10))
	if res.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		if dec.Decode(&e) != nil || e.Error == "" {
			fail(w, 502, "неверный ответ службы")
			return
		}
		fail(w, 422, e.Error)
		return
	}
	var out proxy.State
	if dec.Decode(&out) != nil || out.Revision == "" {
		fail(w, 502, "неверный ответ службы")
		return
	}
	if action != "state" && action != "check" {
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "proxy."+engine+"."+action+".ok", 0); err != nil {
			s.internal(w, err)
			return
		}
	}
	respond(w, 200, out)
}

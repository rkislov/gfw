package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/httpsproxy"
	"github.com/rkislov/gfw/internal/ids"
)

type httpsService struct {
	mu     sync.Mutex
	config httpsproxy.Policy
	err    string
	live   *httpsproxy.Proxy
	srv    *http.Server
	events []httpsproxy.Event
}

func (s *Server) StartHTTPS() {
	h := &s.https
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.PKI == nil {
		return
	}
	raw, e := s.PKI.InspectionConfig()
	if e == nil {
		e = json.Unmarshal(raw, &h.config)
	}
	if e == nil && h.config.Enabled {
		e = s.setHTTPS(h.config, false)
	}
	if e != nil {
		h.err = e.Error()
	}
}
func (h *httpsService) stop() {
	if h.live != nil {
		h.live.Close()
		h.live = nil
	}
	if h.srv != nil {
		h.srv.Close()
		h.srv = nil
	}
}
func (s *Server) CloseHTTPS() {
	h := &s.https
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stop()
}
func (s *Server) scanHTTPS(ctx context.Context, d ids.Download) (ids.Verdict, error) {
	var v ids.Verdict
	err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/ids/download", d, &v)
	return v, err
}
func (h *httpsService) record(v httpsproxy.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, v)
	if len(h.events) > 256 {
		h.events = h.events[1:]
	}
}

// Caller serializes prepare, durable save and listener replacement.
func (s *Server) setHTTPS(p httpsproxy.Policy, save bool) error {
	h := &s.https
	var next *httpsproxy.Proxy
	var ln net.Listener
	var err error
	if p.Enabled {
		if (p.Signatures != "off" || p.IOC != "off") && s.AgentSocket == "" {
			return errors.New("для проверки нужен Linux-агент")
		}
		next, err = httpsproxy.New(p, s.PKI.InspectionCertificate, s.scanHTTPS, h.record)
		if err != nil {
			return err
		}
		if h.srv == nil || h.config.Listen != p.Listen {
			ln, err = net.Listen("tcp4", p.Listen)
			if err != nil {
				next.Close()
				return err
			}
		}
	}
	if save {
		p.Revision++
		raw, e := json.Marshal(p)
		if e == nil {
			e = s.PKI.SaveInspectionConfig(raw)
		}
		if e != nil {
			if ln != nil {
				ln.Close()
			}
			if next != nil {
				next.Close()
			}
			return e
		}
	}
	if ln != nil || !p.Enabled {
		h.stop()
	} else if h.live != nil {
		h.live.Close()
	}
	h.config = p
	h.live = next
	h.err = ""
	if ln != nil {
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, Handler: http.HandlerFunc(h.serve)}
		h.srv = srv
		go func() {
			e := srv.Serve(ln)
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.srv == srv && !errors.Is(e, http.ErrServerClosed) {
				h.err = "Слушатель остановлен"
				h.stop()
			}
		}()
	}
	return nil
}
func (h *httpsService) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	live := h.live
	h.mu.Unlock()
	if live == nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	live.ServeHTTP(w, r)
}
func (s *Server) httpsRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/pki/https", s.httpsPolicy)
	api.HandleFunc("PUT /api/v1/pki/https", s.httpsPolicy)
	api.HandleFunc("POST /api/v1/pki/https/ca", s.httpsPolicy)
}
func (s *Server) httpsPolicy(w http.ResponseWriter, r *http.Request) {
	if s.PKI == nil {
		fail(w, 503, "нет хранилища сертификатов")
		return
	}
	h := &s.https
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Method != "GET" {
		var p httpsproxy.Policy
		if decode(w, r, &p) != nil || p.Revision != h.config.Revision {
			fail(w, 409, "обновите конфигурацию")
			return
		}
		if e := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "pki.https."+r.Method+".request", 0); e != nil {
			s.internal(w, e)
			return
		}
		if r.Method == "POST" {
			if h.config.Enabled || h.config.CA != "" && p.CA != h.config.CA {
				fail(w, 409, "для замены CA сначала выключите прокси и обновите страницу")
				return
			}
			ca, e := s.PKI.CreateInspectionCA()
			if e != nil {
				s.internal(w, e)
				return
			}
			p = h.config
			p.CA = ca.ID
		} else {
			p.CA = h.config.CA
			if p.Enabled && (p.IOC != "off" || p.Signatures != "off") {
				var status struct {
					Confirmed bool       `json:"confirmed_enabled"`
					Runtime   ids.Status `json:"runtime"`
				}
				if s.AgentSocket == "" || agentclient.Call(r.Context(), s.AgentSocket, "GET", "/v1/ids", nil, &status) != nil || !status.Confirmed || !status.Runtime.Running || p.IOC != "off" && status.Runtime.FileIOCSnapshot == "" {
					fail(w, 422, "сначала подтвердите настройки Suricata и выбранные источники проверки")
					return
				}
			}
		}
		if e := s.setHTTPS(p, true); e != nil {
			fail(w, 422, e.Error())
			return
		}
	}
	var pem []byte
	if h.config.CA != "" {
		pem, _ = s.PKI.PublicPEM(h.config.CA)
	}
	events := slices.Clone(h.events)
	slices.Reverse(events)
	respond(w, 200, map[string]any{"policy": h.config, "running": h.live != nil, "error": h.err, "events": events, "certificate": string(pem)})
}

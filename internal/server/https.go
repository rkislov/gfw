package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/httpsproxy"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
)

type httpsService struct {
	mu          sync.Mutex
	config      httpsproxy.Policy
	err         string
	live        *httpsproxy.Proxy
	srv         *http.Server
	transparent net.Listener
	security    securityHistory
	events      []httpsproxy.Event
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
	if e == nil && (h.config.Enabled || h.config.Transparent) {
		e = s.setHTTPS(h.config, false)
	}
	if e != nil {
		h.err = e.Error()
	}
}
func (h *httpsService) ready() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.transparent != nil && h.live != nil
}
func (h *httpsService) stop() {
	if h.transparent != nil {
		h.transparent.Close()
		h.transparent = nil
	}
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
	b := h.security.slot(time.Now())
	switch v.Result {
	case "block":
		b.Blocked++
		b.Checked++
	case "clean", "alert":
		b.Checked++
	}
	if v.Verdict.IOC {
		b.IOC++
	}
	h.events = append(h.events, v)
	if len(h.events) > 256 {
		h.events = h.events[1:]
	}
}

// Caller serializes prepare, durable save and listener replacement.
func (s *Server) setHTTPS(p httpsproxy.Policy, save bool) error {
	h := &s.https
	var next *httpsproxy.Proxy
	var ln, redirect net.Listener
	var err error
	if p.Enabled || p.Transparent {
		if (p.Transparent || p.Signatures != "off" || p.IOC != "off") && s.AgentSocket == "" {
			return errors.New("для проверки нужен Linux-агент")
		}
		next, err = httpsproxy.New(p, s.PKI.InspectionCertificate, s.scanHTTPS, h.record)
		if err != nil {
			return err
		}
		if p.Enabled && (h.srv == nil || h.config.Listen != p.Listen) {
			ln, err = net.Listen("tcp4", p.Listen)
			if err != nil {
				next.Close()
				return err
			}
		}
		if p.Transparent && h.transparent == nil {
			redirect, err = net.Listen("tcp4", ":"+strconv.Itoa(inspection.HTTPSPort))
			if err != nil {
				if ln != nil {
					ln.Close()
				}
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
			if redirect != nil {
				redirect.Close()
			}
			if next != nil {
				next.Close()
			}
			return e
		}
	}
	if h.live != nil {
		h.live.Close()
	}
	if (ln != nil || !p.Enabled) && h.srv != nil {
		h.srv.Close()
		h.srv = nil
	}
	if !p.Transparent && h.transparent != nil {
		h.transparent.Close()
		h.transparent = nil
	}
	if redirect != nil {
		h.transparent = redirect
		go s.serveTransparent(redirect)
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
func (s *Server) serveTransparent(ln net.Listener) {
	h := &s.https
	lookup := func(ctx context.Context, t inspection.Tuple) (inspection.Target, error) {
		var target inspection.Target
		err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/firewall/https", t, &target)
		return target, err
	}
	for {
		conn, err := ln.Accept()
		h.mu.Lock()
		if h.transparent != ln {
			h.mu.Unlock()
			if conn != nil {
				conn.Close()
			}
			return
		}
		if err != nil {
			h.err = "Остановлена прозрачная инспекция"
			h.stop()
			h.mu.Unlock()
			return
		}
		h.live.AcceptTransparent(conn, lookup)
		h.mu.Unlock()
	}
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
	if r.Method != "GET" {
		s.changeMu.Lock()
		defer s.changeMu.Unlock()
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
			if h.config.Enabled || h.config.Transparent || h.config.CA != "" && p.CA != h.config.CA {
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
			if h.config.Transparent && !p.Transparent {
				state, err := s.agentState(r)
				if err != nil {
					s.agentError(w, err)
					return
				}
				if state.HTTPSRequired {
					fail(w, 409, "Сначала отключите HTTPS в правилах МСЭ и подтвердите изменения")
					return
				}
			}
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

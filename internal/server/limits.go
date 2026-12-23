package server

import (
	"context"
	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"net/http"
	"net/netip"
	"time"
)

func (s *Server) policyLimits(w http.ResponseWriter, r *http.Request) {
	if s.AgentSocket == "" {
		fail(w, 503, "Linux-агент не подключён")
		return
	}
	var result struct {
		Revision int64              `json:"revision"`
		Counters []agent.LimitCount `json:"counters"`
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/firewall/limits", nil, &result); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, result)
}

func (s *Server) policyHits(w http.ResponseWriter, r *http.Request) {
	if s.AgentSocket == "" {
		fail(w, 503, "Linux-агент не подключён")
		return
	}
	var result agent.RuleHits
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/firewall/hits", nil, &result); err != nil {
		s.agentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

func (s *Server) quarantine(w http.ResponseWriter, r *http.Request) {
	if s.AgentSocket == "" {
		fail(w, 503, "Нужен Linux-агент")
		return
	}
	var input any
	if r.Method == "POST" {
		var req agent.BanRequest
		if decode(w, r, &req) != nil {
			fail(w, 400, "Проверьте параметры")
			return
		}
		addr, e := netip.ParseAddr(req.IP)
		if e != nil || addr.Zone() != "" {
			fail(w, 422, "Введите IP-адрес")
			return
		}
		action := "block"
		if req.Remove {
			action = "remove"
		}
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "quarantine."+action+".request:"+addr.String(), 0); err != nil {
			s.internal(w, err)
			return
		}
		input = req
	}
	var result agent.QuarantineView
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := agentclient.Call(ctx, s.AgentSocket, r.Method, "/v1/firewall/quarantine", input, &result); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, result)
}

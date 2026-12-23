package server

import (
	"context"
	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"net/http"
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

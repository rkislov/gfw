package server

import (
	"context"
	"encoding/hex"
	"fmt"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/connections"
	"net/http"
	"time"
)

func (s *Server) connectionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/connections/list", s.listConnections)
	mux.HandleFunc("POST /api/v1/connections/delete", s.deleteConnections)
}
func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	var filter connections.Filter
	if decode(w, r, &filter) != nil || filter.Validate() != nil {
		fail(w, 422, "проверьте фильтр соединений")
		return
	}
	if s.AgentSocket == "" {
		fail(w, 503, "Linux-агент не подключён")
		return
	}
	var result connections.Snapshot
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/connections/list", filter, &result); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, result)
}
func (s *Server) deleteConnections(w http.ResponseWriter, r *http.Request) {
	var selection connections.Selection
	if decode(w, r, &selection) != nil || len(selection.IDs) == 0 || len(selection.IDs) > 1000 {
		fail(w, 422, "выберите от 1 до 1000 соединений")
		return
	}
	for _, id := range selection.IDs {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != 32 {
			fail(w, 422, "некорректный ID соединения")
			return
		}
	}
	actor := requestIdentity(r).Name
	audit := func(ctx context.Context, outcome string) error {
		for _, id := range selection.IDs {
			if err := s.Store.LogAuditActor(ctx, actor, "connections.delete."+outcome+":"+id, 0); err != nil {
				return err
			}
		}
		return nil
	}
	if err := audit(r.Context(), "request"); err != nil {
		s.internal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	var result connections.Result
	var err error
	if s.AgentSocket == "" {
		err = fmt.Errorf("Linux-агент не подключён")
	} else {
		err = agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/connections/delete", selection, &result)
	}
	outcome := "success"
	if err != nil || result.Failed > 0 {
		outcome = "failed"
	}
	auditCtx, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer stop()
	if logErr := audit(auditCtx, fmt.Sprintf("%s.deleted-%d.missing-%d.protected-%d.failed-%d", outcome, result.Deleted, result.Missing, result.Protected, result.Failed)); logErr != nil {
		s.internal(w, logErr)
		return
	}
	if err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, result)
}

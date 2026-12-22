package server

import (
	"context"
	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"log/slog"
	"time"
)

func (s *Server) RunSchedules(ctx context.Context) {
	if s.AgentSocket == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := s.importSchedules(ctx); err != nil {
			slog.Warn("schedule audit delivery failed", "error", err)
		}
	}
}
func (s *Server) importSchedules(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	var events []agent.Record
	if err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/schedules/events", nil, &events); err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	ids := make([]string, 0, len(events))
	for _, event := range events {
		action := "policy.schedule." + event.Status + ":" + event.RuleID + ":" + event.ID
		if event.Error != "" {
			action += ":" + event.Error
		}
		if err := s.Store.LogAuditOnce(ctx, "scheduler", action, event.Revision); err != nil {
			return err
		}
		ids = append(ids, event.ID)
	}
	var result struct {
		OK bool `json:"ok"`
	}
	return agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/schedules/ack", ids, &result)
}

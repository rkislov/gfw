package server

import (
	"encoding/json"
	"github.com/rkislov/gfw/internal/agent"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScheduleAuditRetriesLostAcknowledgement(t *testing.T) {
	s, _ := setup(t)
	dir, err := os.MkdirTemp("/tmp", "gfw-schedule-audit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "a.sock")
	listener, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	acks := 0
	remote := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			json.NewEncoder(w).Encode([]agent.Record{{Kind: "schedule", ID: "test-event", RuleID: "temporary", Status: "inactive", Revision: 3, CreatedAt: time.Now()}})
		} else {
			acks++
			if acks == 1 {
				w.WriteHeader(503)
				return
			}
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	})}
	go remote.Serve(listener)
	defer remote.Close()
	if err := s.importSchedules(t.Context()); err == nil {
		t.Fatal("missing failed acknowledgement")
	}
	if err := s.importSchedules(t.Context()); err != nil {
		t.Fatal(err)
	}
	events, err := s.Store.Audit(t.Context())
	if err != nil || len(events) != 1 || events[0].Actor != "scheduler" || events[0].Action != "policy.schedule.inactive:temporary:test-event" {
		t.Fatal(events, err)
	}
}

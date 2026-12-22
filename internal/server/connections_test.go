package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectionDeleteAuditsBeforeAgentAndAfterResult(t *testing.T) {
	s, handler := setup(t)
	dir, err := os.MkdirTemp("/tmp", "gfw-connections-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "a.sock")
	listener, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	agent := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events, err := s.Store.Audit(r.Context())
		if err != nil || len(events) != 1 || events[0].Action != "connections.delete.request:"+id {
			t.Error("missing audit intent", events, err)
		}
		if r.URL.Path != "/v1/connections/delete" {
			t.Error(r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]int{"deleted": 1, "missing": 0, "protected": 0, "failed": 0})
	})}
	go agent.Serve(listener)
	defer agent.Close()
	body := `{"ids":["` + id + `"]}`
	if response := request(handler, "POST", "/api/v1/connections/delete", body, nil); response.Code != 401 {
		t.Fatal(response.Code)
	}
	response := request(handler, "POST", "/api/v1/connections/delete", body, map[string]string{"Authorization": "Bearer " + testToken})
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	events, err := s.Store.Audit(context.Background())
	if err != nil || len(events) != 2 || !strings.Contains(events[0].Action, "success.deleted-1") {
		t.Fatal(events, err)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/fess"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestMonitorAuthorizationAndRedaction(t *testing.T) {
	s := etServer(t)
	if err := s.EnableMonitor(filepath.Join(t.TempDir(), "monitor")); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	req := func(method, path string, data any, want int) string {
		t.Helper()
		body, _ := json.Marshal(data)
		r := httptest.NewRequest(method, "/api/v1/monitor"+path, bytes.NewReader(body))
		if want != 401 {
			r.Header.Set("Authorization", "Bearer fixture")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("expected %d, received %d", want, w.Code)
		}
		return w.Body.String()
	}
	req("GET", "", nil, 401)
	settings := s.monitor.View().Settings
	settings.Token = "12345:abcdefghijklmnopqrstuvwxyz"
	settings.Chat = "-100"
	settings.Telegram = true
	settings.Password = "fixture-private"
	data := map[string]any{"settings": settings}
	for _, body := range []string{req("PUT", "", data, 200), req("GET", "", nil, 200)} {
		if strings.Contains(body, settings.Token) || strings.Contains(body, settings.Password) || !strings.Contains(body, `"has_token":true`) {
			t.Fatal("invalid secret response")
		}
	}
	req("PUT", "", data, 409)
	req("POST", "/restart", map[string]any{"id": "other", "revision": 1}, 409)
	req("POST", "/test", map[string]any{"channel": "smtp", "revision": 2}, 409)
	req("POST", "/test", map[string]any{"channel": "telegram", "revision": 1}, 409)
}
func TestMonitorAgentRecoveryAndTraffic(t *testing.T) {
	s := etServer(t)
	if err := s.EnableMonitor(filepath.Join(t.TempDir(), "monitor")); err != nil {
		t.Fatal(err)
	}
	cfg := s.monitor.View().Settings
	cfg.AutoServices = true
	if err := s.monitor.Save(cfg, false, false); err != nil {
		t.Fatal(err)
	}
	s.AgentSocket = filepath.Join(t.TempDir(), "a")
	l, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/monitor", func(w http.ResponseWriter, r *http.Request) {
		c := monitor.Probe("services", "DNS", true, starts.Load() > 0, "DNS")
		c.Restart = true
		c.Revision = 9
		respond(w, 200, agent.MonitorState{Collector: true, Checks: []monitor.Check{c}})
	})
	mux.HandleFunc("GET /v1/traffic/status", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, traffic.Status{Conntrack: true, NFLOG: true, Queued: 8, Capacity: 10})
	})
	mux.HandleFunc("POST /v1/monitor/restart", func(w http.ResponseWriter, r *http.Request) {
		var in agent.RestartRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ID != "services" || in.Revision != 9 || in.Manual {
			t.Error("wrong restart")
		}
		starts.Add(1)
		respond(w, 200, map[string]bool{"ok": true})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go srv.Serve(l)
	defer srv.Close()
	s.sampleMonitor(t.Context())
	if starts.Load() != 0 {
		t.Fatal("premature restart")
	}
	s.sampleMonitor(t.Context())
	s.sampleMonitor(t.Context())
	v := s.monitor.View()
	if starts.Load() != 1 || len(v.Events) != 4 || v.Events[0].Kind != "recovered" || v.Events[1].Kind != "restart" || v.Events[2].Name != "Очередь записи в ClickHouse" || v.Queued != 0 {
		t.Fatalf("unexpected result %+v", v.Events)
	}
}

func TestMonitorFESSListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	m := &fessManager{runtime: fess.New(nil, func(fess.Event) {})}
	defer func() { _ = m.runtime.Set(nil); m.runtime.Release() }()
	m.confirmed.Revision = 2
	m.confirmed.Config = fess.Config{Enabled: true, Listen: addr, Sites: []fess.Site{{Host: "test.example.org", Path: "/", Mode: "log", Upstream: "http://127.0.0.1:9001"}}}
	if m.restoreMonitor(2, false) || m.checkMonitor().State != "error" {
		t.Fatal("port conflict not detected")
	}
	l.Close()
	m.pending = &fessPending{}
	if m.restoreMonitor(2, false) || m.checkMonitor().Restart {
		t.Fatal("pending changes ignored")
	}
	m.pending = nil
	if m.restoreMonitor(1, false) || !m.restoreMonitor(2, false) || m.checkMonitor().State != "ok" {
		t.Fatal(m.startError)
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if !m.restoreMonitor(2, true) || m.checkMonitor().State != "ok" {
		t.Fatal(m.startError)
	}
}

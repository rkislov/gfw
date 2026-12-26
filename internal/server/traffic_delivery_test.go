package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func deliveryServer(t *testing.T, insert, batch, ack http.HandlerFunc) *Server {
	t.Helper()
	s := etServer(t)
	ch := httptest.NewServer(insert)
	t.Cleanup(ch.Close)
	s.traffic = &trafficManager{client: traffic.Connect(traffic.Destination{URL: ch.URL, Database: "default"}), initialized: true}
	// Keep the socket path below the Darwin limit even with long test names.
	dir, err := os.MkdirTemp("/tmp", "gw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s.AgentSocket = filepath.Join(dir, "agent")
	l, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/traffic/status", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, traffic.Status{Run: "test", Conntrack: true, NFLOG: true})
	})
	mux.HandleFunc("GET /v1/traffic/batch", batch)
	mux.HandleFunc("POST /v1/traffic/ack", ack)
	agent := &http.Server{Handler: mux}
	go agent.Serve(l)
	t.Cleanup(func() { agent.Close() })
	return s
}

type deliveryStatus struct {
	Error      string
	AgentError string `json:"agent_error"`
	Agent      traffic.Status
	Pending    bool      `json:"ack_pending"`
	Failures   int       `json:"ack_failures"`
	LastWrite  time.Time `json:"last_write"`
}

func pollDelivery(t *testing.T, s *Server) deliveryStatus {
	t.Helper()
	w := httptest.NewRecorder()
	s.trafficStatus(w, httptest.NewRequest("GET", "/api/v1/traffic/status", nil))
	var status deliveryStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != 200 {
		t.Fatalf("status %d: %v", w.Code, err)
	}
	return status
}

func TestTrafficStatusDuringSlowAck(t *testing.T) {
	started := make(chan struct{})
	s := deliveryServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) },
		func(w http.ResponseWriter, r *http.Request) {
			respond(w, 200, traffic.Batch{Cursor: 1, Events: []traffic.Event{{EventID: "test-1", Kind: "rule"}}})
		},
		func(w http.ResponseWriter, r *http.Request) {
			close(started)
			time.Sleep(3400 * time.Millisecond) // longer than the old ACK deadline
			respond(w, 200, map[string]bool{"ok": true})
		})
	done := make(chan struct{})
	go func() { s.deliverTraffic(context.Background()); close(done) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no ack")
	}
	start := time.Now()
	status := pollDelivery(t, s)
	delay := time.Since(start)
	<-done
	if delay > time.Second || !status.Pending || status.Error != "" || status.AgentError != "" || status.Agent.Run != "test" {
		t.Fatalf("poll took %s, status %+v", delay, status)
	}
	if st := pollDelivery(t, s); st.Pending || st.Error != "" || st.Failures != 0 || st.LastWrite.IsZero() {
		t.Fatalf("after ACK: %+v", st)
	}
}

func TestTrafficAckRecovery(t *testing.T) {
	first := traffic.Event{EventID: "test-1", Kind: "rule"}
	second := traffic.Event{EventID: "test-2", Kind: "rule"}
	for name, events := range map[string][]traffic.Event{
		"retained": {first}, "appended": {first, second}, "removed": nil, "advanced": {second},
	} {
		t.Run(name, func(t *testing.T) {
			batches := make(chan traffic.Batch, 2)
			batches <- traffic.Batch{Cursor: 1, Events: []traffic.Event{first}}
			batches <- traffic.Batch{Cursor: 2, Events: events}
			inserts := make(chan string, 4)
			acks := make(chan int64, 2)
			s := deliveryServer(t, func(w http.ResponseWriter, r *http.Request) {
				// Each successful write in this scenario contains exactly one
				// new row, even when the previous ACK was lost.
				raw, err := io.ReadAll(r.Body)
				if err != nil || !strings.HasSuffix(r.URL.Query().Get("query"), "FORMAT RowBinary") {
					t.Error("unexpected insert", err, r.URL)
					w.WriteHeader(400)
					return
				}
				rows, err := (traffic.Bulk{Body: raw, Count: 1}).Decode()
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				inserts <- rows[0].EventID
			}, func(w http.ResponseWriter, r *http.Request) { respond(w, 200, <-batches) },
				func(w http.ResponseWriter, r *http.Request) {
					var body struct{ Cursor int64 }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					acks <- body.Cursor
					respond(w, 200, map[string]bool{"ok": body.Cursor == 2})
				})
			s.deliverTraffic(context.Background())
			if st := pollDelivery(t, s); !st.Pending || st.Failures != 1 || st.Error == "" || !st.LastWrite.IsZero() {
				t.Fatalf("failed ACK: %+v", st)
			}
			s.deliverTraffic(context.Background())
			if st := pollDelivery(t, s); st.Pending || st.Error != "" || st.Failures != 1 || st.LastWrite.IsZero() {
				t.Fatalf("recovered: %+v", st)
			}
			if len(acks) == 0 || <-acks != 1 || len(inserts) == 0 || <-inserts != first.EventID {
				t.Fatal("initial delivery missing")
			}
			if len(events) > 0 {
				if len(acks) != 1 || <-acks != 2 {
					t.Fatal("did not use fresh cursor")
				}
				if events[len(events)-1] == second && (len(inserts) != 1 || <-inserts != second.EventID) {
					t.Fatal("expected only the new event")
				}
			}
			if len(inserts)+len(acks) != 0 {
				t.Fatal("duplicate delivery or spurious ACK")
			}
			s.AgentSocket = filepath.Join(filepath.Dir(s.AgentSocket), "missing")
			if pollDelivery(t, s).AgentError == "" {
				t.Fatal("missing agent not reported")
			}
		})
	}
}

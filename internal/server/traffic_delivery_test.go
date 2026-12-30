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
	return deliveryWithStatus(t, insert, batch, ack, traffic.Status{Run: "test", Conntrack: true, NFLOG: true})
}

func deliveryWithStatus(t *testing.T, insert, batch, ack http.HandlerFunc, status traffic.Status) *Server {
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
		respond(w, 200, status)
	})
	mux.HandleFunc("GET /v1/traffic/segments", func(w http.ResponseWriter, r *http.Request) {
		var segments []traffic.AuditSegment
		if r.URL.Query().Get("before") != "1" {
			segments = append(segments, traffic.AuditSegment{ID: 5, Run: strings.Repeat("c", 32), Window: traffic.AuditWindow{First: 1, Last: 2, Original: 1, Reply: 1, MinMS: 10, MaxMS: 15, ReplySum: 2}})
		}
		respond(w, 200, segments)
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

func TestTrafficAuditCheck(t *testing.T) {
	run := strings.Repeat("c", 32)
	noWrite := func(w http.ResponseWriter, r *http.Request) {
		t.Error("audit check attempted delivery")
		w.WriteHeader(500)
	}
	for _, tc := range []struct {
		name  string
		body  string
		code  int
		match bool
	}{
		{"empty", "", 409, false},
		{"unavailable", "", 503, false},
		{"match", `{"rows":3,"ids":3,"original":2,"reply":1}`, 200, true},
		{"duplicate", `{"rows":3,"ids":2,"original":2,"reply":1}`, 200, false},
		{"missing-reply", `{"rows":2,"ids":2,"original":2,"reply":0}`, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := traffic.Status{Run: run, Queued: 5, Audit: traffic.AuditStats{Rejected: 1}}
			if tc.name != "empty" {
				st.AuditWindow = traffic.AuditWindow{First: 12, Last: 14, Original: 2, Reply: 1, MinMS: 1, MaxMS: 5}
			}
			s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.name == "empty" || r.URL.Query().Get("param_prefix") != run+"-p-" {
					t.Error("invalid audit request")
				}
				if tc.name == "unavailable" {
					http.Error(w, "internal db error", 500)
					return
				}
				io.WriteString(w, tc.body)
			}, noWrite, noWrite, st)
			w := httptest.NewRecorder()
			s.trafficAuditCheck(w, httptest.NewRequest("GET", "/api/v1/traffic/audit-check", nil))
			if w.Code != tc.code || strings.Contains(w.Body.String(), "internal db error") {
				t.Fatal(w.Code, w.Body.String())
			}
			if tc.code != 200 {
				return
			}
			var got struct {
				Result traffic.AuditCheck
				Audit  traffic.AuditStats
				Queued int
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Result.Matched != tc.match || got.Result.Window != st.AuditWindow || got.Queued != st.Queued || got.Audit.Rejected != 1 {
				t.Fatal(err, w.Body.String())
			}
		})
	}
}

func TestArchivedAuditCheck(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("param_prefix") != strings.Repeat("c", 32)+"-p-" {
			t.Error("wrong run")
		}
		io.WriteString(w, `{"rows":2,"ids":2,"original":1,"reply":1,"reply_sum":2}`)
	}
	noCall := func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }
	s := deliveryWithStatus(t, handler, noCall, noCall, traffic.Status{Run: strings.Repeat("e", 32)})
	for _, tc := range []struct {
		q      string
		code   int
		expect string
	}{
		{"before=0", 200, `"id":5`}, {"segment=5", 200, `"matched":true`}, {"segment=6", 404, ""}, {"segment=0", 400, ""}, {"before=-4", 400, ""},
	} {
		w := httptest.NewRecorder()
		s.trafficAuditCheck(w, httptest.NewRequest("GET", "/api/v1/traffic/audit-check?"+tc.q, nil))
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.expect) {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
}

func TestAuditPathDoesNotReplaceDeliveryProof(t *testing.T) {
	run := strings.Repeat("d", 32)
	st := traffic.Status{Run: run, AuditWindow: traffic.AuditWindow{First: 1, Last: 2, Original: 2, MinMS: 10000, MaxMS: 11000}}
	noWrite := func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected write"); w.WriteHeader(500) }
	for _, test := range []struct {
		name, body string
		valid      bool
	}{
		{"collision", `{"packets":2,"ambiguous":2}`, true},
		{"concurrent drain", `{"packets":3,"rules":3}`, false},
		{"truncated", `{"packets":2,"rules":1}`, false},
		{"unavailable", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if q.Get("param_prefix") == run+"-p-" {
					io.WriteString(w, `{"rows":2,"ids":2,"original":2}`)
					return
				}
				if q.Get("param_run") != run+"-" || q.Get("param_start") != "8000" || q.Get("param_end") != "13000" {
					t.Error("scope", q)
				}
				if test.body == "" {
					http.Error(w, "internal db error", 500)
					return
				}
				io.WriteString(w, test.body)
			}, noWrite, noWrite, st)
			w := httptest.NewRecorder()
			s.trafficAuditCheck(w, httptest.NewRequest("GET", "/api/v1/traffic/audit-check?path=1", nil))
			var got struct {
				Result traffic.AuditCheck
				Path   *traffic.PathReport
				Error  string `json:"path_error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || !got.Result.Matched || (got.Error == "") != test.valid || (got.Path != nil) != test.valid || strings.Contains(w.Body.String(), "internal db error") {
				t.Fatal(err, w.Body.String())
			}
		})
	}
}

func TestBackgroundPacketSample(t *testing.T) {
	run := strings.Repeat("a", 32)
	st := traffic.Status{Run: run, Audit: traffic.AuditStats{Ready: true}, AuditWindow: traffic.AuditWindow{First: 1, Last: 2, Original: 2, MinMS: 10000, MaxMS: 11000, Directions: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}}
	noWrite := func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected write"); w.WriteHeader(500) }
	for _, pending := range []int{0, 3, 5} {
		previous := auditWatch{segment: traffic.AuditSegment{Run: run, Window: st.AuditWindow}, evicted: st.Evicted}
		if pending == 5 {
			st.Oldest = time.Now().UnixMilli()
			st.AuditWindow.MaxMS = st.Oldest
		}
		st.Queued = pending
		s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
			if pending == 3 {
				t.Error("queried unconfirmed rows")
			}
			if r.URL.Query().Get("param_prefix") == run+"-p-" {
				io.WriteString(w, `{"rows":2,"ids":2,"original":2}`)
				return
			}
			io.WriteString(w, `{"packets":2,"rules":2,"kernel_pairs":2,"original_pairs":2}`)
		}, noWrite, noWrite, st)
		sample := s.sampleTraffic(t.Context(), s.traffic.client, &previous)
		if pending != 3 && sample.State != "paired" || pending == 3 && sample.State != "pending" {
			t.Fatalf("%+v %+v", sample, sample.Check)
		}
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestTrafficQueueDeliveryAPI(t *testing.T) {
	type reply struct {
		body                      []byte
		id, wait, remaining, mode string
	}
	replies := make(chan reply, 1)
	writes := make(chan []byte, 2)
	acks := make(chan int, 2)
	drain := int64(11)
	s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		writes <- raw
	}, func(w http.ResponseWriter, r *http.Request) {
		b := <-replies
		if q := r.URL.Query(); q.Get("format") != "rowbinary-v1" || q.Get("wait") != b.wait {
			t.Errorf("query %v, want wait=%q", q, b.wait)
		}
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Length", strconv.Itoa(len(b.body)))
		h.Set("X-GFW-Mode", b.mode)
		h.Set("X-GFW-Remaining", b.remaining)
		if b.id == "" {
			h.Set("X-GFW-Count", "0")
			h.Set("X-GFW-Cursor", "0")
		} else {
			h.Set("X-GFW-Count", "1")
			h.Set("X-GFW-Cursor", b.id)
			h.Set("X-GFW-Last", b.id)
		}
		w.Write(b.body)
	}, func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Cursor int }
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		acks <- b.Cursor
		time.Sleep(3 * time.Millisecond)
		respond(w, 200, map[string]bool{"ok": true})
	}, traffic.Status{QueueMode: traffic.Economy, L7Received: 27, FlightRows: 1, DrainSeconds: &drain})
	defer s.traffic.client.Close()

	// Use the production encoder to make valid RowBinary fixtures.
	encode := func(id string) []byte {
		t.Helper()
		b := traffic.Batch{Events: []traffic.Event{{EventID: id, Kind: "rule", Action: "accept"}}}
		if err := s.traffic.client.Insert(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		return <-writes
	}
	type stats struct {
		deliveryStatus
		Rows int    `json:"last_batch_rows"`
		MS   int64  `json:"last_delivery_ms"`
		Poll *int64 `json:"next_poll_ms"`
	}
	status := func() stats {
		t.Helper()
		w := httptest.NewRecorder()
		s.trafficStatus(w, httptest.NewRequest("GET", "/api/v1/traffic/status", nil))
		var st stats
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != 200 || st.Error != "" || st.AgentError != "" {
			t.Fatalf("status %d: %+v, %v", w.Code, st, err)
		}
		return st
	}
	replies <- reply{mode: traffic.Economy, remaining: "0"}
	if s.deliverTraffic(t.Context()) || len(acks) != 0 || len(writes) != 0 {
		t.Fatal("empty batch caused a delivery")
	}
	if st := status(); st.Rows != 0 || st.MS != 0 || !st.LastWrite.IsZero() || st.Pending || st.Agent.QueueMode != traffic.Economy ||
		st.Agent.L7Received != 27 || st.Agent.FlightRows != 1 || st.Agent.DrainSeconds == nil || *st.Agent.DrainSeconds != drain {
		t.Fatalf("idle status or agent fields: %+v", st)
	}
	for i, step := range []struct {
		wait, remaining, mode string
		delay                 int64
	}{
		{"1", "1", traffic.Economy, 0}, // Long poll wakes to a short batch with more rows waiting.
		{"", "0", traffic.Economy, 400},
		{"", "0", traffic.Latency, 40},
		{"", "", "", 150}, // Legacy agent.
	} {
		id := strconv.Itoa(i + 1)
		body := encode(id)
		replies <- reply{body, id, step.wait, step.remaining, step.mode}
		more := s.deliverTraffic(t.Context())
		st := status()
		if more != (step.delay == 0) || st.Poll == nil || *st.Poll != step.delay || st.MS < 3 || st.Rows != 1 ||
			st.Pending || st.Failures != 0 || st.LastWrite.IsZero() {
			t.Fatalf("after ACK %s: more=%t, status=%+v", id, more, st)
		}
		if len(writes) != 1 || !bytes.Equal(<-writes, body) || len(acks) != 1 || <-acks != i+1 {
			t.Fatalf("unexpected insert or ACK for %s", id)
		}
	}
	for _, invalid := range []reply{{mode: "skip"}, {remaining: "-1"}, {remaining: "10000001"}, {remaining: "bad"}} {
		replies <- invalid
		if _, err := s.readTraffic(t.Context(), &traffic.Batch{}); err == nil {
			t.Errorf("accepted invalid agent hints: %+v", invalid)
		}
	}
}

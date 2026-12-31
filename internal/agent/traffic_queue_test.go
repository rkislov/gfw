//go:build gfwload

package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestTrafficQueueFrozenBatchAPI(t *testing.T) {
	c, _, err := traffic.LoadFixture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	m := &Manager{}
	m.SetTraffic(c)
	mux := http.NewServeMux()
	registerTraffic(mux, m)
	request := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), method, "/v1/traffic/"+path, strings.NewReader(body))
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s: HTTP %d, want %d", method, path, w.Code, want)
		}
		return w
	}
	status := func() traffic.Status {
		t.Helper()
		w := request("GET", "status", "", 200)
		var s traffic.Status
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := status(); s.QueueMode != traffic.Balanced {
		t.Fatalf("initial mode %q", s.QueueMode)
	}
	request("PUT", "queue", `{"limit":10000,"disk_mib":64,"queue_mode":"economy"}`, 200)
	request("PUT", "queue", `{"limit":12000}`, 200)
	request("PUT", "queue", `{"limit":15000,"queue_mode":"skip"}`, 422)
	if s := status(); s.QueueMode != traffic.Economy || s.Capacity != 12000 || s.DiskMiB != 64 {
		t.Fatalf("legacy update or invalid mode changed queue: %+v", s)
	}

	const path = "batch?format=rowbinary-v1"
	waiting := make(chan *httptest.ResponseRecorder, 1)
	go func() { waiting <- request("GET", path+"&wait=1", "", 200) }()
	select {
	case <-waiting:
		t.Fatal("empty long poll returned immediately")
	case <-time.After(30 * time.Millisecond):
	}
	if err := c.CommitPackets(t.Context(), []traffic.Event{{At: 1000, Direction: "original"}, {At: 1001, Direction: "reply"}}); err != nil {
		t.Fatal(err)
	}
	var first *httptest.ResponseRecorder
	select {
	case first = <-waiting:
	case <-time.After(time.Second):
		t.Fatal("commit did not wake the long poll")
	}
	if h := first.Header(); h.Get("X-GFW-Count") != "2" || h.Get("X-GFW-Remaining") != "0" || h.Get("X-GFW-Cursor") != "2" ||
		h.Get("X-GFW-Mode") != traffic.Economy || h.Get("X-GFW-Replay") != "false" || h.Get("X-GFW-Protected") != "true" {
		t.Fatalf("first flight: %v", h)
	}
	events, err := (traffic.Bulk{Body: first.Body.Bytes(), Count: 2}).Decode()
	if err != nil || len(events) != 2 || events[0].Direction != "original" || events[1].Direction != "reply" {
		t.Fatalf("unexpected events: %+v, %v", events, err)
	}

	// A later append and mode change may update hints but never the frozen bytes.
	if err := c.CommitPackets(t.Context(), []traffic.Event{{At: 1002, Direction: "original"}}); err != nil {
		t.Fatal(err)
	}
	request("PUT", "queue", `{"limit":12000,"queue_mode":"latency"}`, 200)
	request("POST", "ack", `{"cursor":3}`, 503)
	if s := status(); s.Queued != 3 || s.FlightRows != 2 || s.QueueMode != traffic.Latency {
		t.Fatalf("before ACK: %+v", s)
	}
	retry := request("GET", path, "", 200)
	if h := retry.Header(); h.Get("X-GFW-Remaining") != "1" || h.Get("X-GFW-Replay") != "true" || h.Get("X-GFW-Mode") != traffic.Latency ||
		h.Get("X-GFW-Cursor") != "2" || h.Get("X-GFW-Last") != first.Header().Get("X-GFW-Last") || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatalf("replayed flight: %v", h)
	}
	request("POST", "ack", `{"cursor":2}`, 200)
	if s := status(); s.Queued != 1 || s.FlightRows != 0 {
		t.Fatalf("after ACK: %+v", s)
	}
	next := request("GET", path, "", 200)
	if h := next.Header(); h.Get("X-GFW-Remaining") != "0" || h.Get("X-GFW-Cursor") != "3" || h.Get("X-GFW-Count") != "1" || h.Get("X-GFW-Replay") != "false" {
		t.Fatalf("next flight: %v", h)
	}
	request("POST", "ack", `{"cursor":3}`, 200)
	if s := status(); s.Queued != 0 || s.FlightRows != 0 {
		t.Fatalf("queue did not drain: %+v", s)
	}
}

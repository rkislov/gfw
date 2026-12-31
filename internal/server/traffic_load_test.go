//go:build gfwload

package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/traffic"
)

// Run only in the isolated ClickHouse container in scripts/qualification/traffic-load.sh.
func TestTrafficLoad(t *testing.T) {
	c, send, err := traffic.LoadFixture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if mode := os.Getenv("GFW_LAB_QUEUE_MODE"); mode != "" {
		st, err := c.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err = c.SetQueueConfig(t.Context(), traffic.QueueConfig{Limit: st.Capacity, Mode: mode}); err != nil {
			t.Fatal(err)
		}
		t.Logf("collector queue mode %s", mode)
	}
	m := &agent.Manager{}
	m.SetTraffic(c)
	s := etServer(t)
	s.AgentSocket = filepath.Join(t.TempDir(), "agent")
	l, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: agent.Handler(m)}
	go srv.Serve(l)
	defer srv.Close()
	client := traffic.Connect(traffic.Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	if err = client.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	var unavailable atomic.Bool
	if os.Getenv("GFW_TEST_OUTAGE") == "1" {
		target, _ := url.Parse("http://127.0.0.1:8123")
		proxy := httputil.NewSingleHostReverseProxy(target)
		unavailable.Store(true)
		gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			proxy.ServeHTTP(w, r)
		}))
		defer gateway.Close()
		client = traffic.Connect(traffic.Destination{URL: gateway.URL, Database: "default", User: "default"})
	}
	s.traffic = &trafficManager{client: client, initialized: true}
	ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.RunTraffic(ctx) }()
	defer func() { cancel(); <-done }()
	total := 2000000
	if os.Getenv("GFW_TEST_LONG") == "1" {
		total = 7500000
	}
	const rate = 125000
	bytes, packets := uint64(1440), uint64(1)
	e := traffic.Event{Source: "10.2.0.16", Destination: "192.0.2.123", DestinationPort: 443, ReplySource: "192.0.2.123", ReplyDestination: "10.2.0.16", ReplySourcePort: 443, FlowID: "0123456789abcdef0123456789abcdef", In: 3, Out: 2, Protocol: 6, Bytes: &bytes, Packets: &packets}
	start := time.Now()
	peak := 0
	for i := range total {
		if i%1000 == 0 {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / rate)))
			e.At = time.Now().UnixMilli()
		}
		if i%10 == 0 {
			e.FlowID = "0123456789abcdef01234567" + strconv.FormatInt(0x10000000+int64(i)/10, 16)
		}
		e.SourcePort = uint16(1200 + (i/10)%60000)
		e.ReplyDestinationPort = e.SourcePort
		e.Kind = "rule"
		e.Direction = "forward"
		e.Rule = "lanToInet"
		e.Action = "accept"
		e.Revision = 53
		if i%10 < 3 {
			e.Kind = []string{"new", "update", "destroy"}[i%10]
			e.Direction = ""
			e.Rule = ""
			e.Action = ""
			e.Revision = 0
		}
		send(e)
		if i%rate == 0 {
			st, err := c.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if i == 3*rate && unavailable.Load() {
				s.traffic.mu.Lock()
				msg := s.traffic.lastError
				s.traffic.mu.Unlock()
				if msg == "" || st.AckRate != 0 || st.Queued < 300000 {
					t.Fatalf("expected stalled exporter, got %q and %+v", msg, st)
				}
				t.Log("restoring ClickHouse after", msg)
				unavailable.Store(false)
			}
			peak = max(peak, st.Queued)
			t.Logf("sent=%d queued=%d buffered=%d lost=%d ack/s=%.0f", i, st.Queued, st.Buffered, st.Lost, st.AckRate)
		}
	}
	for {
		st, err := c.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s.traffic.mu.Lock()
		msg := s.traffic.lastError
		s.traffic.mu.Unlock()
		if msg != "" || st.Lost != 0 || st.Evicted != 0 || st.BufferOverflow != 0 || st.Error != "" {
			t.Fatal(msg, st)
		}
		if st.Queued == 0 && st.Buffered == 0 && st.NFLOGReceived+st.ConntrackReceived == uint64(total) {
			elapsed := time.Since(start)
			speed := float64(total) / elapsed.Seconds()
			if len(c.History()) < 10 {
				t.Fatal("missing queue history")
			}
			t.Logf("elapsed=%s events/s=%.0f sampledPeak=%d final=%+v", elapsed, speed, peak, st)
			if speed < 100000 {
				t.Fatal("throughput below target")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

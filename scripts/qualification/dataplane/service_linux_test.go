package bench

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/traffic"
)

// Run after the isolated recovery test, while fault_lab still queues UDP
// probes. The API listener must not own the collector or the queue binding.
func TestCollectorOwnership(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_PHASE") != "ownership" {
		t.Skip("requires audit.sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	dir := t.TempDir()
	socket := filepath.Join(dir, "control.sock")
	spool := filepath.Join(dir, "traffic")
	done := make(chan error, 1)
	go func() { done <- agent.RunAuditService(ctx, spool, socket) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	proxy := func() func() {
		m := new(agent.Manager)
		m.SetAuditSocket(socket)
		l, err := net.Listen("unix", filepath.Join(dir, "proxy.sock"))
		if err != nil {
			t.Fatal(err)
		}
		s := &http.Server{Handler: agent.Handler(m)}
		go s.Serve(l)
		return func() { s.Close(); m.StopQueues() }
	}
	status := func() traffic.Status {
		for ctx.Err() == nil {
			var st traffic.Status
			if _, err := os.Stat(socket); err == nil && agentclient.Call(ctx, filepath.Join(dir, "proxy.sock"), "GET", "/v1/traffic/status", nil, &st) == nil && st.Audit.Ready {
				return st
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("audit unavailable")
		return traffic.Status{}
	}
	shutdown := proxy()
	before := status()
	if other, err := traffic.Open(spool); err == nil {
		other.Close()
		t.Fatal("second owner")
	}
	shutdown()
	if err := os.WriteFile("/tmp/ownership", []byte("ready"), 0600); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		if _, e := os.Stat("/tmp/probes-sent"); e == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer proxy()()
	for {
		st := status()
		if st.Audit.Committed < before.Audit.Committed+16 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if st.Run != before.Run || st.Audit.Committed != before.Audit.Committed+16 || st.Audit.Errors+st.Audit.Rejected+st.Audit.KernelDrops+st.Audit.Rebinds != 0 {
			t.Fatal(st.Audit)
		}
		t.Log("collected 16 probes without the management API")
		return
	}
}

// Exercise the package executable across exec, including NFLOG events
// received on one side of the reload for packets committed on the other.
func TestLiveHandoff(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_PHASE") != "handoff" {
		t.Skip("requires handoff.sh")
	}
	const sock = "/run/gfw-audit/control.sock"
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	db := traffic.Connect(traffic.Destination{URL: "http://127.0.0.1:8123", Database: "handoff", User: "default"})
	defer db.Close()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for ctx.Err() == nil {
		var s traffic.Status
		must(agentclient.Call(ctx, sock, "GET", "/v1/traffic/status", nil, &s))
		a := s.Audit
		if a.QueueSeen != 2400 || a.QueueBreaks != 0 || a.Reloads != 3 || a.Committed != 2400 || a.Original != 1200 || a.Reply != 1200 || a.KernelDrops+a.Rebinds+a.Errors+a.Rejected+s.Lost+s.BufferOverflow+s.NFLOGInvalid+s.Evicted > 0 {
			t.Fatal(a, s.Lost, s.NFLOGInvalid)
		}
		res, err := agentclient.Open(ctx, sock, "GET", "/v1/traffic/batch?format=rowbinary-v1", nil)
		must(err)
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		must(err)
		n, err := strconv.Atoi(res.Header.Get("X-GFW-Count"))
		must(err)
		if n > 0 {
			cursor, err := strconv.ParseInt(res.Header.Get("X-GFW-Cursor"), 10, 64)
			must(err)
			b := traffic.Bulk{Body: data, Count: n, Cursor: cursor, LastID: res.Header.Get("X-GFW-Last"), Protected: res.Header.Get("X-GFW-Protected") == "true", Replay: res.Header.Get("X-GFW-Replay") == "true"}
			must(db.InsertParallel(ctx, b))
			must(agentclient.Call(ctx, sock, "POST", "/v1/traffic/ack", map[string]int64{"cursor": cursor}, new(map[string]bool)))
			continue
		}
		if s.Buffered != 0 || s.Queued != 0 || s.NFLOGReceived < 2400 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		var segs []traffic.AuditSegment
		must(agentclient.Call(ctx, sock, "GET", "/v1/traffic/segments?before=0", nil, &segs))
		if len(segs) != 1 || segs[0].Run != s.Run || segs[0].Window.First != 1 || segs[0].Window.Last != 2400 {
			t.Fatal(segs)
		}
		v, err := db.CheckAudit(ctx, s.Run, segs[0].Window)
		must(err)
		p, err := db.CheckPath(ctx, s.Run, segs[0].Window)
		must(err)
		t.Logf("reloads=%d rows=%d original=%d reply=%d path=%+v", a.Reloads, v.Rows, v.Original, v.Reply, p)
		if v.QueueIDs != 2400 || v.QueueOffsets != 1 || p.OriginalPairs != 1200 || p.ReplyPairs != 1200 || s.AuditWindow.First != 1 || s.AuditWindow.Last != 2400 || s.AuditWindow.Directions != segs[0].Window.Directions || !v.Matched || !v.DirectionsMatch || v.Unique != 2400 || p.Rules != 2400 || p.KernelPairs != 2400 || s.NFLOGReceived != 2400 {
			t.Fatal("incomplete handoff")
		}
		return
	}
	t.Fatal(ctx.Err())
}

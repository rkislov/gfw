package bench

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

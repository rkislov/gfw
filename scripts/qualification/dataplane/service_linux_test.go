package bench

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/server"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/vpncred"
)

// Exercise the packaged exporter and collector protocol, including the
// agent's Unix reverse proxy. No credentials or host service sockets.
func serviceDelivery(t *testing.T, ctx context.Context, c *traffic.Collector, d traffic.Destination) func() {
	t.Helper()
	root := t.TempDir()
	socket := func(name string, m *agent.Manager) (string, func()) {
		path := filepath.Join(root, name)
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: agent.Handler(m)}
		go srv.Serve(listener)
		t.Cleanup(func() { srv.Close() })
		return path, func() { srv.Shutdown(context.Background()) }
	}
	m := &agent.Manager{}
	m.SetTraffic(c)
	backend, stopBackend := socket("wal.sock", m)
	proxy := &agent.Manager{}
	proxy.SetAuditSocket(backend)
	front, stopFront := socket("agent.sock", proxy)
	dir := filepath.Join(root, "vault")
	vault, err := vpncred.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = vault.Put("clickhouse", d); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(root, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := &server.Server{AgentSocket: front, Store: st}
	if err = s.EnableTraffic(dir); err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.RunTraffic(run) }()
	t.Logf("service export via agent IPC: %d WALs", len(c.JournalWriters()))
	return func() { cancel(); <-done; stopFront(); stopBackend() }
}

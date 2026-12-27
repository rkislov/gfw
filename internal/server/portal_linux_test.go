package server

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/policy"
)

// Run only in a fresh container prepared by scripts/qualification/l7.sh.
func TestPortalForward(t *testing.T) {
	if os.Getenv("GFW_PORTAL_LAB") != "isolated" {
		t.Skip("requires disposable Linux namespaces")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GFW_PORTAL_NETWORKS", "192.0.2.0/24")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	m, err := agent.NewManager(dir, agent.NFT{Path: nft}, policy.Safety{LANInterface: "left", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	srv := &http.Server{Handler: agent.Handler(m)}
	go srv.Serve(ln)
	defer srv.Close()
	c := policy.Default()
	c.Zones[0].Interfaces = []string{"left"}
	c.Rules = []policy.Rule{{ID: "http", Name: "Web", Enabled: true, SourceZone: "lan", AccessGroup: "office", Family: "ipv4", Protocol: "tcp", DestinationPort: 8080, Action: "accept", Chain: "forward"}}
	rec, err := m.Apply(agent.ApplyRequest{ID: "test-portal", Revision: 2, TimeoutSeconds: 60, Config: c})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(rec.ID); err != nil {
		t.Fatal(err)
	}
	s, h := setup(t)
	s.AgentSocket = socket
	if err = s.EnableIdentity(dir); err != nil {
		t.Fatal(err)
	}
	defer s.CloseIdentity()
	_, err = s.identity.Save(t.Context(), identity.User{Name: "alice", Source: "local", Role: "user", Grants: []string{"group:office"}}, "test-only-secret", false)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) {
		t.Helper()
		r := httptest.NewRequest("POST", "https://gate.test/connect", strings.NewReader(body))
		r.RemoteAddr = "192.0.2.2:40001"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://gate.test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	server := exec.Command("ip", "netns", "exec", "right", "python3", "-m", "http.server", "8080", "--bind", "198.51.100.2")
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(300 * time.Millisecond)
	probe := func(want bool) {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", "left", "python3", "-c", "import socket; s=socket.create_connection(('198.51.100.2',8080),1); s.sendall(b'HEAD / HTTP/1.0\\r\\n\\r\\n'); assert b'200' in s.recv(64)").CombinedOutput()
		if (err == nil) != want || err != nil && !strings.Contains(string(out), "TimeoutError") {
			t.Fatal(fmt.Sprint(err), string(out))
		}
		t.Log("HTTP reachable", want)
	}
	probe(false)
	post(`{"username":"alice","password":"test-only-secret"}`)
	probe(true)
	post(`{"logout":true}`)
	probe(false)
}

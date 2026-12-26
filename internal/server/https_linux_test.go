package server

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/httpsproxy"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/pki"
	"github.com/rkislov/gfw/internal/policy"
)

// Only in a disposable network namespace. See scripts/qualification/https.sh.
func TestTransparentGateway(t *testing.T) {
	if os.Getenv("GFW_TEST_HTTPS_GATEWAY") != "1" {
		t.Skip("requires isolated gateway lab")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	m, err := agent.NewManager(filepath.Join(dir, "agent"), agent.NFT{Path: "/usr/sbin/nft"}, policy.Safety{LANInterface: "lan0", ManagementPort: 8443})
	check(err)
	defer m.Close()
	work, err := os.MkdirTemp("/dev/shm", "sensor-")
	check(err)
	defer os.RemoveAll(work)
	b, err := ids.NewRuntime("/usr/bin/suricata", work, t.TempDir(), 65534, 65534)
	check(err)
	m.SetIDSBackend(b)
	defer b.Close()
	cfg := ids.Config{Enabled: true, Mode: "ids", Interfaces: []string{"lan0"}, HomeNet: []string{"10.77.0.0/24"}, Rules: `alert http any any -> any any (msg:"GFW download test"; file.data; content:"/sid"; sid:1000101; rev:1;)`, FileIOC: &ids.FileIOC{Snapshot: strings.Repeat("a", 64), Lists: map[string]string{"sha256": fmt.Sprintf("%x\n", sha256.Sum256([]byte("/ioc")))}}}
	_, err = m.IDSApply(agent.IDSRequest{ID: "ids-test-1", Revision: 1, TimeoutSeconds: 60, Config: cfg})
	check(err)
	_, err = m.Confirm("ids-test-1")
	check(err)
	socket := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", socket)
	check(err)
	srv := &http.Server{Handler: agent.Handler(m)}
	go srv.Serve(ln)
	defer srv.Close()
	vault, err := pki.Open(filepath.Join(dir, "pki"))
	check(err)
	defer vault.Close()
	ca, err := vault.CreateInspectionCA()
	check(err)
	pem, err := vault.PublicPEM(ca.ID)
	check(err)
	trust := filepath.Join(dir, "ca.crt")
	check(os.WriteFile(trust, pem, 0600))
	s := Server{PKI: vault, AgentSocket: socket}
	check(s.setHTTPS(httpsproxy.Policy{Transparent: true, CA: ca.ID, Inspect: []string{"*"}, Clients: []string{"10.77.0.0/24"}}, true))
	s.CloseHTTPS()
	s.StartHTTPS()
	defer s.CloseHTTPS()
	if !s.https.ready() {
		t.Fatal(s.https.err)
	}
	c := policy.Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	c.Rules = []policy.Rule{{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Action: "accept", Family: "ipv4", SourceZone: "lan", DestinationZone: "wan", Protocol: "tcp", DestinationPort: 443, HTTPS: &inspection.HTTPS{Signatures: "alert", Files: "block", Bypass: []string{"*.skip.example.org"}}}}
	_, err = m.Apply(agent.ApplyRequest{ID: "rule-test-1", Revision: 1, TimeoutSeconds: 60, Config: c})
	check(err)
	if !m.State().HTTPSRequired {
		t.Fatal("missing pending guard")
	}
	_, err = m.Confirm("rule-test-1")
	check(err)
	if !m.State().HTTPSRequired {
		t.Fatal("missing confirmed guard")
	}
	request := func(path, host, want string, status int) {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", "client", "python3", "-c", `
import socket, ssl, http.client, sys
_,ca,host,path,code=sys.argv
ctx=ssl.create_default_context(cafile='/tmp/site.crt' if host=='login.skip.example.org' else ca)
with ctx.wrap_socket(socket.create_connection(('203.0.113.1',443),10),server_hostname=host) as s:
    s.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
    res=http.client.HTTPResponse(s)
    res.begin()
    body=res.read()
    assert res.status==int(code) and body==(path.encode() if code=='200' else b''),(res.status,body)
`, trust, host, path, fmt.Sprint(status)).CombinedOutput()
		s.https.mu.Lock()
		events := append([]httpsproxy.Event(nil), s.https.events...)
		s.https.mu.Unlock()
		if err != nil || len(events) == 0 || events[len(events)-1].Result != want || events[len(events)-1].RuleID != "web" {
			t.Fatalf("request %s: %v %s %+v", path, err, out, events)
		}
		t.Log(host, path, status, want)
	}

	request("/ok", "download.example.org", "clean", 200)
	request("/sid", "download.example.org", "alert", 200)
	request("/ioc", "download.example.org", "block", 403)
	request("/ioc", "login.skip.example.org", "bypass", 200)
	_, err = m.Apply(agent.ApplyRequest{ID: "rule-test-2", Revision: 2, TimeoutSeconds: 60, Config: policy.Default()})
	check(err)
	if !m.State().HTTPSRequired {
		t.Fatal("listener needed for rollback")
	}
	_, err = m.Rollback("rule-test-2")
	check(err)
	request("/ioc", "download.example.org", "block", 403)
}

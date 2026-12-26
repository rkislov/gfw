package connections

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
)

// Run only in a disposable, isolated network namespace with a preconfigured
// client namespace (10.77.0.2 via lan0) and a route to TEST-NET-3 via wan0.
func TestHTTPSRedirect(t *testing.T) {
	if os.Getenv("GFW_TEST_HTTPS_NFT") != "1" {
		t.Skip("requires isolated Linux nftables lab")
	}
	c := policy.Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	c.Rules = []policy.Rule{
		{ID: "deny", Name: "deny", Enabled: true, Chain: "forward", Action: "drop", Family: "ipv4", Protocol: "any", Destination: "203.0.113.2/32"},
		{ID: "web", Name: "web", Enabled: true, Chain: "forward", Action: "accept", Family: "ipv4", SourceZone: "lan", DestinationZone: "wan", Protocol: "tcp", DestinationPort: 443, HTTPS: &inspection.HTTPS{Signatures: "alert", Files: "block"}},
	}
	s := policy.Safety{LANInterface: "lan0", ManagementPort: 8443}
	text, err := policy.CompileLogged(c, s, 1)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("nft", "delete", "table", "inet", "gfw").Run()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: inspection.HTTPSPort})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client := exec.Command("ip", "netns", "exec", "client", "python3", "-c", `
import socket
for dest in [('203.0.113.2',443), ('10.77.0.1',15443)]:
    try: socket.create_connection(dest,0.25)
    except OSError: continue
    raise RuntimeError('unexpected access')
s=socket.create_connection(('203.0.113.1',443),2)
assert s.recv(2)==b'ok'
`)
	client.Stderr = os.Stderr
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	defer client.Process.Kill()
	ln.SetDeadline(time.Now().Add(4 * time.Second))
	conn, err := ln.AcceptTCP()
	if err != nil {
		out, _ := exec.Command("nft", "list", "table", "inet", "gfw").CombinedOutput()
		t.Fatalf("%v %s", err, out)
	}
	defer conn.Close()
	tuple := inspection.Tuple{Client: netip.MustParseAddrPort(conn.RemoteAddr().String()), Local: netip.MustParseAddrPort(conn.LocalAddr().String())}
	ip, label, err := HTTPSDestination(tuple)
	if err != nil || ip.String() != "203.0.113.1" || c.HTTPSRules(s)[label].RuleID != "web" {
		t.Fatalf("tuple=%v original=%s label=%016x err=%v", tuple, ip, label, err)
	}
	conn.Write([]byte("ok"))
	if err := client.Wait(); err != nil {
		t.Fatal(err)
	}
}

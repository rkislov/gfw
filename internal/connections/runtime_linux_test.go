//go:build linux

package connections

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

func TestKernelSelectedDeleteAndManagementProtection(t *testing.T) {
	if os.Getenv("GFW_CONNTRACK_LAB") != "1" {
		t.Skip("requires disposable Linux network namespace")
	}
	command := exec.Command("nft", "-f", "-")
	command.Stdin = strings.NewReader(`table inet gfw_connections_test {
 chain input {
 type filter hook input priority 0; policy accept;
 ct state new,established counter
 }
}
`)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("enable conntrack: %s %v", out, err)
	}
	defer exec.Command("nft", "delete", "table", "inet", "gfw_connections_test").Run()
	safety := policy.Safety{LANInterface: "lo", ManagementPort: 18443}
	var sockets []net.Conn
	defer func() {
		for _, socket := range sockets {
			socket.Close()
		}
	}()
	for _, port := range []string{"18443", "18080", "18081"} {
		server, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		client, err := net.Dial("tcp", server.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, client, accepted)
		client.Write([]byte("test"))
		data := make([]byte, 4)
		accepted.Read(data)
	}
	time.Sleep(50 * time.Millisecond)
	snapshot, err := List(Filter{Address: "127.0.0.1", Protocol: 6}, safety)
	if err != nil {
		t.Fatal(err)
	}
	var protected, target, other Flow
	for _, flow := range snapshot.Flows {
		switch flow.Event.DestinationPort {
		case 18443:
			protected = flow
		case 18080:
			target = flow
		case 18081:
			other = flow
		}
	}
	if protected.ID == "" || !protected.Protected || target.ID == "" || other.ID == "" {
		t.Fatalf("missing connections: %+v", snapshot)
	}
	result, err := Delete(Selection{IDs: []string{protected.ID, target.ID}}, safety)
	if err != nil || result.Deleted != 1 || result.Protected != 1 || result.Failed != 0 {
		t.Fatalf("delete: %+v %v", result, err)
	}
	snapshot, err = List(Filter{Address: "127.0.0.1", Protocol: 6}, safety)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, flow := range snapshot.Flows {
		found[flow.ID] = true
	}
	if found[target.ID] || !found[protected.ID] || !found[other.ID] {
		t.Fatalf("unrelated or protected connection affected: %+v", snapshot)
	}
	sockets[0].Write([]byte("live"))
	data := make([]byte, 4)
	sockets[1].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := sockets[1].Read(data); err != nil {
		t.Fatal("management connection interrupted", err)
	}
	result, err = Delete(Selection{IDs: []string{target.ID}}, safety)
	if err != nil || result.Missing != 1 || result.Deleted != 0 {
		t.Fatalf("stale ID: %+v %v", result, err)
	}
	snapshot, err = List(Filter{Address: "127.0.0.1", Protocol: 6}, safety)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, flow := range snapshot.Flows {
		if flow.ID == protected.ID || flow.ID == other.ID {
			ids = append(ids, flow.ID)
		}
	}
	result, err = Delete(Selection{IDs: ids}, safety)
	if err != nil || result.Deleted != 1 || result.Protected != 1 || result.Failed != 0 {
		t.Fatalf("batch: %+v %v", result, err)
	}

}

package netconfig

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Use only in a disposable, disconnected network namespace (see docs).
func TestNetworkExtrasIsolated(t *testing.T) {
	if os.Getenv("GFW_NET23_LAB") != "1" {
		t.Skip("requires isolated Linux network")
	}
	ip, e := networkBinary("ip")
	if e != nil {
		t.Fatal(e)
	}
	host := Linux{IP: ip, LAN: "labLAN", Root: t.TempDir()}
	for _, n := range []string{"labLAN", "labWAN"} {
		if err := host.cmd("link", "add", n, "type", "veth", "peer", "name", n+"p"); err != nil {
			t.Fatal(err)
		}
		defer host.cmd("link", "del", n)
		for _, port := range []string{n, n + "p"} {
			if e = host.cmd("link", "set", port, "up"); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = host.cmd("addr", "add", "10.8.0.1/24", "dev", "labLAN"); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	initial, e := readCard(ctx, "labWAN")
	if e != nil {
		t.Fatal(e)
	}
	card := initial
	card.GRO = !card.GRO
	backend := ExtendedBackend{Backend: host, Host: host, Defaults: func() []Card { return nil }}
	c := Empty()
	c.Interfaces = []Link{{Name: "labWAN", Type: "physical", Up: true, MTU: 1500, Adopt: true, Addresses: []string{"192.0.2.1/24", "192.0.2.9/32"}, VirtualIPs: []string{"192.0.2.9/32"}}}
	c.ARP = []Neighbor{{"labWAN", "192.0.2.55", "02:00:00:00:00:05"}}
	c.Cards = []Card{card}
	before, _, e := backend.Prepare(c, Empty())
	if e != nil {
		t.Fatal(e)
	}
	if e = backend.Activate(c, Empty()); e != nil {
		t.Fatal(e)
	}
	if e = backend.Verify(c); e != nil {
		t.Fatal(e)
	}
	if e = backend.Restore(before); e != nil {
		t.Fatal(e)
	}
	current, e := readCard(ctx, "labWAN")
	if e != nil || current != initial {
		t.Fatal("NIC rollback", current, e)
	}
	entries, e := host.permanent()
	if e != nil || entries[c.ARP[0].key()] != "" {
		t.Fatal("ARP rollback", entries, e)
	}
	links, _, e := host.live()
	if e != nil || len(links["labWAN"].Link.Addresses) != 0 || links["labLAN"].Link.Addresses[0] != "10.8.0.1/24" {
		t.Fatal("address rollback", links, e)
	}
	for _, d := range advancedExample().daemons(true) {
		if d.id != "ntp" && d.id != "ra" {
			continue
		}
		path := filepath.Join(t.TempDir(), d.id+".conf")
		if e = os.WriteFile(path, []byte(d.config), 0600); e != nil {
			t.Fatal(e)
		}
		args := append([]string{"-p"}, d.args[1:]...)
		if d.id == "ra" {
			args = []string{"--configtest", "-C", path}
		}
		if _, e = tool(ctx, d.program, args...); e != nil {
			t.Fatal(e)
		}
	}
	f, e := renderNetplan(advancedExample())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = generate(ctx, map[string]File{}, f); e != nil {
		t.Fatal(e)
	}
}

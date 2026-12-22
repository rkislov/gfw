//go:build linux

package xdpguard

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/vishvananda/netlink"
)

// Run in a disposable network namespace with CAP_BPF and CAP_NET_ADMIN.
func TestLinuxPreflight(t *testing.T) {
	if os.Getenv("GFW_TEST_ISOLATED_XDP") != "1" {
		t.Skip("requires isolated Linux network")
	}
	for _, name := range []string{"testlan", "testwan"} {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { netlink.LinkDel(l) })
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	b := New()
	defer b.Deactivate()
	c := Config{Mode: "generic", Match: "source", Interfaces: []string{"testwan"}, Block: []string{"192.0.2.1"}}
	if err := b.Preflight(c, "testlan"); err != nil {
		t.Fatal(err)
	}
	if ports, err := b.Ports(); err != nil || len(ports) != 0 {
		t.Fatal(ports, err)
	}
	if err := b.Activate(c, "testlan"); err != nil {
		t.Fatal(err)
	}
	initial, err := b.Ports()
	if err != nil || len(initial) != 1 {
		t.Fatal(initial, err)
	}
	c.Block = nil
	c.Feed = &feed.Filter{SHA256: strings.Repeat("a", 64)}
	for i := 0; i < 179622; i++ {
		c.Feed.Values = append(c.Feed.Values, fmt.Sprintf("10.%d.%d.%d/32", i>>16, (i>>8)&255, i&255))
	}
	if err := b.Preflight(c, "testlan"); err != nil {
		t.Fatal(err)
	}
	final, err := b.Ports()
	if err != nil || len(final) != 1 || initial[0].ProgramID != final[0].ProgramID {
		t.Fatal(final, err)
	}
	if err = b.Verify(c, "testlan"); err != nil {
		t.Fatal(err)
	}
	if err = b.Preflight(c, "testwan"); err == nil {
		t.Fatal("LAN accepted")
	}
}

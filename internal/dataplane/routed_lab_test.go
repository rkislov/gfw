package dataplane

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
)

func TestRoutedLab(t *testing.T) {
	fixture := func() DirectConfig {
		c := directFixture()
		c.Policy.NAT = nil
		c.Policy.Rules[2].L7 = &l7.Policy{Unknown: "drop", Groups: []l7.Group{{Name: "DNS", Apps: []string{"DNS"}, Action: "log"}}}
		return c
	}
	vpn := netip.MustParsePrefix("10.50.0.0/24")
	via := netip.MustParseAddr("192.0.2.2")
	p, err := CompileRoutedLab(fixture(), vpn, via)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"linux_cp", "linux_nl", "tap", "af_packet", "gfw_audit"} {
		if !strings.Contains(p.Startup, "plugin "+name+"_plugin.so { enable }") {
			t.Fatal(p.Startup)
		}
	}
	for _, bad := range []string{"nat_plugin", "memif", "nat44", "route-no-paths", "ip route add"} {
		if strings.Contains(p.Startup+strings.Join(p.Prepare, " "), bad) {
			t.Fatal(bad)
		}
	}
	if !slices.Equal(p.Inspect[:4], []string{"gfw policy wan", "gfw policy lan", "gfw l7-load", "gfw return-only lan"}) ||
		!strings.HasPrefix(p.Inspect[4], "gfw wal-async") || len(p.Bindings) != 2 || len(p.Mirrors) != 2 || len(p.Linux) != 4 ||
		len(p.Activate) != 2 || p.Install != "route add 10.50.0.0/24 via 192.0.2.2 dev lcp-lanp" || strings.Replace(p.Install, " add ", " del ", 1) != p.Withdraw {
		t.Fatal("missing policy, audit or route")
	}
	for _, ip := range []string{"192.0.2.0", "192.0.2.1", "192.0.2.255", "203.0.113.1", "2001:db8::1"} {
		if _, err := CompileRoutedLab(fixture(), vpn, netip.MustParseAddr(ip)); err == nil {
			t.Errorf("accepted next hop %s", ip)
		}
	}
	for _, cidr := range []string{"10.50.0.1/24", "192.0.2.0/25", "198.51.100.0/24", "0.0.0.0/0", "2001:db8::/32"} {
		if _, err := CompileRoutedLab(fixture(), netip.MustParsePrefix(cidr), via); err == nil {
			t.Errorf("accepted route %s", cidr)
		}
	}
	for name, change := range map[string]func(*DirectConfig){
		"nat":       func(c *DirectConfig) { c.Policy.NAT = directFixture().Policy.NAT },
		"other app": func(c *DirectConfig) { c.Policy.Rules[2].L7.Groups[0].Apps = []string{"GitHub"} },
		"unknown":   func(c *DirectConfig) { c.Policy.Rules[2].L7.Unknown = "allow" },
		"IPS":       func(c *DirectConfig) { c.IPSQueues = 2 },
		"XSK":       func(c *DirectConfig) { c.XSKQueues = 2 },
		"reserve":   func(c *DirectConfig) { c.Workers[0] = 0 },
		"no L7":     func(c *DirectConfig) { c.Policy.Rules[2].L7 = nil },
		"no audit":  func(c *DirectConfig) { c.Policy.PacketAudit = false },
	} {
		c := fixture()
		change(&c)
		if _, err := CompileRoutedLab(c, vpn, via); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

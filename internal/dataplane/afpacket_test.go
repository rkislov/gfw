package dataplane

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/tuning"
)

func packetFixture() Config {
	c := fabricFixture()
	c.Engine = afInline
	c.PCI = nil
	return c
}

func TestAFPacketIdleOptIn(t *testing.T) {
	c := packetFixture()
	c.Inline.AFPacketIdle = true
	p, err := Compile(c)
	if err != nil || len(p.Commands) != 11 || p.Commands[10] != "gfw packet-idle on" || p.Commands[5] != "gfw audit host-wanp host-lanp" {
		t.Fatal(err, p.Commands)
	}
	for i, name := range afNames {
		if p.Commands[i+6] != "set interface rx-mode host-"+name+" polling" {
			t.Fatal(p.Commands)
		}
	}
	c = fabricFixture()
	c.Inline.AFPacketIdle = true
	if _, err := Compile(c); err == nil {
		t.Fatal("enabled AF_PACKET idle on DPDK")
	}
}

func TestAFPacketInline(t *testing.T) {
	c := packetFixture()
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Interfaces) != 4 || len(p.Bindings) != 2 || len(p.Activate) != 4 || p.HugePages2M != 0 || strings.Contains(p.Startup, "dpdk") || !strings.Contains(p.Startup, "gfw_audit_plugin.so") {
		t.Fatal(p)
	}
	for i, n := range []string{"lanf", "lanp", "wanp", "wanf"} {
		if p.Interfaces[i] != "create host-interface name "+n+" v2 rx-size 2048 rx-per-block 8192 qdisc-bypass-disable" {
			t.Fatal(p.Interfaces)
		}
	}
	for _, b := range p.Bindings {
		if b.Count != 1 || b.Attach != "" || b.Create != "" || len(b.AuditImage()) != 8+entrySize {
			t.Fatal(b)
		}
	}
	if len(p.Commands) != 6 || p.Commands[4] != "gfw packet-buffers" || p.Commands[5] != "gfw audit host-wanp host-lanp" {
		t.Fatal(p.Commands)
	}
	for _, cmd := range p.Commands[:4] {
		if !strings.HasPrefix(cmd, "set interface l2 xconnect ") || strings.Contains(cmd, "lan") == strings.Contains(cmd, "wan") {
			t.Fatal(cmd)
		}
	}
	inv := Inventory{CPU: tuning.CPUAllocation{Panel: []int{0}, Workers: []int{1, 2, 3}, Active: true}}
	if e := inv.checkFabric(c); e != nil {
		t.Fatal(e)
	}
	c.CPU = 0
	if inv.checkFabric(c) == nil {
		t.Fatal("reserved CPU accepted")
	}
	for _, bad := range []func(*Config){
		func(c *Config) { c.Inline = nil },
		func(c *Config) { c.Policy.PacketAudit = false },
		func(c *Config) { c.PCI = []string{"0000:01:00.0"} },
		func(c *Config) { c.Inline.RSS = "ip" },
		func(c *Config) { c.Inline.Workers = []int{2, 3, 4, 5, 6} },
		func(c *Config) { c.Inline.Workers = []int{1} },
		func(c *Config) { c.Inline.WAN = EgressRules{} },
		func(c *Config) { c.Mirror = true },
		func(c *Config) { c.Inside = "198.51.100.1/24" },
	} {
		c := packetFixture()
		bad(&c)
		if p, e := Compile(c); e == nil || p.Startup != "" {
			t.Fatal("unsafe profile accepted", c)
		}
	}
}

func TestAFPacketOuterRing(t *testing.T) {
	c := packetFixture()
	c.Inline.AFPacketRX = 65536
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	for i, cmd := range p.Interfaces {
		if strings.Contains(cmd, "rx-per-block 65536") != (i == 1 || i == 2) {
			t.Fatal(cmd)
		}
	}
	c.Inline.AFPacketRX = 131072
	if _, err = Compile(c); err == nil {
		t.Fatal("unbounded ring")
	}
	c = fabricFixture()
	c.Inline.AFPacketRX = 8192
	if _, err = Compile(c); err == nil {
		t.Fatal("AF_PACKET on DPDK")
	}
}

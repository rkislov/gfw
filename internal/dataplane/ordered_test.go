package dataplane

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/tuning"
)

func TestWorkerIsolation(t *testing.T) {
	p := InlinePlan{Startup: "cpu { main-core 0 }"}
	cpu := tuning.CPUAllocation{Panel: []int{0, 4}, Workers: []int{1, 2, 3}, Active: true}
	got, e := p.WithWorkers(cpu, 2)
	if e != nil || got.Startup != "cpu { main-core 1 corelist-workers 2,3 }" {
		t.Fatal(e, got)
	}
	for _, ids := range [][]int{{4, 2, 3}, {1, 1, 3}, {1, 0, 3}, {1, 3}} {
		cpu.Workers = ids
		if _, e = p.WithWorkers(cpu, 2); e == nil {
			t.Fatal(ids)
		}
	}
}

func TestOrderedEgress(t *testing.T) {
	first := aclRule("outside", 0, "drop")
	first.Name, first.Source, first.SourceGroup, first.SourceInvert = "outside", "", "lan4", true
	first.Protocol = "any"
	first.Service = "web"
	web := first
	web.ID, web.Name, web.Action, web.SourceInvert = "allow", "allow", "accept", false
	v6 := aclRule("v6", 0, "accept")
	v6.Name, v6.Family, v6.Protocol, v6.Source, v6.Destination, v6.DestinationInvert = "v6", "ipv6", "icmpv6", "2001:db8::/32", "2001:db8:aaaa::/48", true
	list := EgressRules{
		Rules:     []policy.Rule{first, web, v6},
		Addresses: []policy.AddressGroup{{ID: "lan4", Name: "net", Family: "ipv4", Networks: []string{"192.0.2.0/25", "192.0.2.0/26", "192.0.2.128/25"}}},
		Services:  []policy.ServiceGroup{{ID: "web", Name: "web", Protocol: "tcp_udp", Ports: []string{"443-444"}}},
	}
	a, e := CompileEgress(list)
	if e != nil {
		t.Fatal(e)
	}
	for _, tt := range []struct {
		s, d string
		p    uint8
		port uint16
		id   string
	}{
		{"192.0.2.1", "198.51.100.1", 6, 443, "allow"}, {"192.0.2.224", "198.51.100.1", 17, 444, "allow"}, {"192.0.3.2", "198.51.100.1", 6, 444, "outside"},
		{"192.0.2.1", "198.51.100.1", 6, 445, "@default"}, {"2001:db8::1", "2001:db8:aaaa::2", 58, 0, "@default"}, {"2001:db8::1", "2001:db8:bbbb::2", 58, 0, "v6"},
	} {
		if id, _ := a.LookupPacket(netip.MustParseAddr(tt.s), netip.MustParseAddr(tt.d), tt.p, tt.port); id != tt.id {
			t.Fatal(tt, id)
		}
	}
	nft, e := a.NFT("lan0")
	if e != nil || !strings.Contains(nft, "meta l4proto 58") || !strings.Contains(a.VPP(), "proto 6 dport 444") {
		t.Fatal(nft, e)
	}
	list.Rules[2].Gateway = "other"
	if a, e = CompileEgress(list); e == nil || a != nil {
		t.Fatal("partial ACL")
	}
}

func fabricFixture() Config {
	fw := policy.Default()
	fw.PacketAudit = true
	r := aclRule("echo", 53, "accept")
	r.Name = "dns"
	leg := EgressRules{Rules: []policy.Rule{r}}
	return Config{Engine: "dpdk-inline", CPU: 1, PCI: []string{"0000:01:00.0", "0000:02:00.0"}, Policy: fw, Inline: &InlineHardware{Workers: []int{2, 3}, LAN: leg, WAN: leg}}
}
func TestDedicatedFabric(t *testing.T) {
	c := fabricFixture()
	p, e := Compile(c)
	if e != nil || len(p.Bindings) != 2 || len(p.Activate) != 4 || strings.Contains(p.String(), "set interface state") || strings.Count(p.Startup, "num-rx-queues 2 num-tx-queues 2") != 2 {
		t.Fatal(p, e)
	}
	for _, line := range p.Commands {
		if strings.Contains(line, "xconnect") && (strings.Contains(line, "fast0") != strings.Contains(line, "gfw0") || strings.Contains(line, "fast1") != strings.Contains(line, "gfw1")) {
			t.Fatal("bypass", line)
		}
	}
	inv := Inventory{CPU: tuning.CPUAllocation{Panel: []int{0}, Workers: []int{1, 2, 3}, Active: true}, Adapters: []Adapter{{PCI: c.PCI[0], NUMA: "0"}, {PCI: c.PCI[1], NUMA: "0"}}, Nodes: []Node{{Name: "node0", CPUs: "0-3", Free2M: 256}}}
	if err := inv.checkFabric(c); err != nil {
		t.Fatal(err)
	}
	inv.Nodes[0].Free2M--
	if inv.checkFabric(c) == nil {
		t.Fatal("not enough huge pages")
	}
	inv.Nodes[0].Free2M++
	inv.Adapters[0].NUMA = "1"
	if inv.checkFabric(c) == nil {
		t.Fatal("NUMA mismatch")
	}
	inv.Adapters[0].NUMA = "0"
	c.Inline.Workers[1] = 0
	if inv.checkFabric(c) == nil {
		t.Fatal("panel CPU")
	}
	c.Inline.Workers[1] = 2
	if _, e = Compile(c); e == nil {
		t.Fatal("shared CPU")
	}
	c = fabricFixture()
	c.Policy.Zones[0].Interfaces = []string{"fast0"}
	if _, e = Compile(c); e == nil {
		t.Fatal("ignored interface binding")
	}
	c = fabricFixture()
	c.Policy.PacketAudit = false
	if _, e = Compile(c); e == nil {
		t.Fatal("no audit")
	}
	c = fabricFixture()
	c.Inline.WAN = EgressRules{}
	if _, e = Compile(c); e == nil {
		t.Fatal("one way only")
	}
}

func TestDualStackFirstMatch(t *testing.T) {
	r := aclRule("deny", 443, "drop")
	r.Name, r.Family, r.Source, r.Destination = "deny", "any", "", ""
	r.Groups = []string{"web"}
	after := r
	after.ID, after.Name, after.Action = "allow", "allow", "accept"
	a, err := CompileEgress(EgressRules{Rules: []policy.Rule{r, after}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"192.0.2.1", "2001:db8::1"} {
		ip := netip.MustParseAddr(host)
		if id, op := a.LookupPacket(ip, ip, 17, 443); id != "deny" || op != "drop" {
			t.Fatal(host, id, op)
		}
	}
	p, err := (InlinePlan{NFT: "required", Startup: "vpp"}).WithACLs(a, a)
	if err != nil || len(p.Egress) != 2 || p.Egress[0].Count != 6 {
		t.Fatal(err)
	}
	data := p.Egress[0].AuditImage()
	data[0] = 0
	if p.Egress[0].AuditImage()[0] != 'G' {
		t.Fatal("mutable module policy")
	}
}

func TestTimedFabricOrder(t *testing.T) {
	c := fabricFixture()
	rule := c.Inline.WAN.Rules[0]
	rule.ID, rule.Name, rule.Action = "closed", "closed", "drop"
	rule.Schedule = &policy.Schedule{Timezone: "UTC", Days: []int{1}, StartMinute: 1380, EndMinute: 60}
	c.Inline.WAN.Rules = append([]policy.Rule{rule}, c.Inline.WAN.Rules...)
	a, err := CompileEgress(c.Inline.WAN)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.policyImage()
	if err != nil || string(raw[:4]) != "GFW2" || len(raw) != 8+2*128 || raw[13] != 2 {
		t.Fatal(err, raw)
	}
	for _, test := range []struct {
		hour int
		want string
	}{{22, "echo"}, {23, "closed"}, {24, "closed"}, {25, "echo"}} {
		id, _ := a.LookupPacketAt(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 17, 53, time.Date(2026, 1, 5, test.hour, 0, 0, 0, time.UTC))
		if id != test.want {
			t.Fatal(test, id)
		}
	}
	rule.Schedule.Timezone = "Europe/Moscow"
	if _, err = CompileEgress(c.Inline.WAN); err == nil {
		t.Fatal("unsupported timezone accepted")
	}
}
func TestRSSPlan(t *testing.T) {
	c := fabricFixture()
	c.Inline.RXQueues, c.Inline.Buffers = 4, 65536
	p, e := Compile(c)
	if e != nil || !strings.Contains(p.Startup, "buffers-per-numa 65536") || !strings.Contains(p.Startup, "num-rx-queues 4 num-tx-queues 2") || !strings.Contains(strings.Join(p.Commands, "\n"), "gfw1 queue 3 worker 1") {
		t.Fatal(e, p)
	}
	c.Inline.Workers = []int{3, 2}
	shuffled, err := Compile(c)
	if err != nil || shuffled.Startup != p.Startup || len(shuffled.RX) != 2 || shuffled.HugePages2M != 320 || c.Inline.Workers[0] != 3 {
		t.Fatal(err, shuffled)
	}
	for i, assignment := range shuffled.RX {
		if assignment.Worker != i || assignment.CPU != i+2 || len(assignment.Queues) != 2 || assignment.Queues[0] != i || assignment.Queues[1] != i+2 {
			t.Fatal(assignment)
		}
	}
	for _, q := range []int{-1, 1, 3, 18, 65} {
		c.Inline.RXQueues = q
		if _, e = Compile(c); e == nil {
			t.Fatal(q)
		}
	}
}

func TestDescriptorBudget(t *testing.T) {
	c := fabricFixture()
	h := c.Inline
	h.RXQueues, h.Descriptors = 8, 4096
	p, err := Compile(c)
	if err != nil || strings.Count(p.Startup, "num-rx-desc 4096 num-tx-desc 4096") != 2 || h.buffers() != 131072 || p.HugePages2M != 448 {
		t.Fatal(p, err)
	}
	h.Buffers = 65536
	if _, err = Compile(c); err == nil {
		t.Fatal("insufficient buffers")
	}
	h.Buffers = 0
	for _, n := range []int{-1, 1, 511, 1025, 8192} {
		h.Descriptors = n
		if _, err = Compile(c); err == nil {
			t.Fatal(n)
		}
	}
	h.Descriptors, h.RXQueues = 4096, 64
	if _, err = Compile(c); err == nil {
		t.Fatal("over budget")
	}
}

func TestRSSSelections(t *testing.T) {
	c := fabricFixture()
	for mode, flags := range map[string]string{"ip": "ipv4 ipv6", "ip-tcp-udp": "ipv4 ipv6 ipv4-tcp ipv4-udp ipv6-tcp ipv6-udp"} {
		c.Inline.RSS = mode
		p, err := Compile(c)
		if err != nil || strings.Count(p.Startup, " rss { "+flags+" }") != 2 {
			t.Fatal(err, p.Startup)
		}
	}
	c.Inline.RSS = "invalid"
	if _, err := Compile(c); err == nil {
		t.Fatal("invalid RSS")
	}
	c.Inline.RSS = "ip"
	c.Inline.Workers = []int{3}
	if _, err := Compile(c); err == nil {
		t.Fatal("single queue RSS")
	}
}

func TestLargeOrderedEgress(t *testing.T) {
	list := EgressRules{}
	for i := 1; i <= 50000; i++ {
		r := aclRule(fmt.Sprintf("rule%d", i), i, "drop")
		r.Name = r.ID
		list.Rules = append(list.Rules, r)
	}
	a, err := CompileEgress(list)
	if err != nil {
		t.Fatal(err)
	}
	src, dst := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1")
	for _, r := range list.Rules {
		id, act := a.LookupPacket(src, dst, 17, uint16(r.DestinationPort))
		if id != r.ID || act != r.Action {
			t.Fatal(r.ID, id, act)
		}
	}
	if _, err = CompileEgress(EgressRules{Rules: append(list.Rules, aclRule("extra", 50001, "drop"))}); err == nil {
		t.Fatal("too many rules")
	}
}

func TestRoutingEgress(t *testing.T) {
	for name, proto := range map[string]uint8{"ospf": 89, "vrrp": 112} {
		r := aclRule("routing", 0, "accept")
		r.Name, r.Protocol = name, name
		a, err := CompileEgress(EgressRules{Rules: []policy.Rule{r}})
		if err != nil {
			t.Fatal(err)
		}
		src, dst := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1")
		if id, act := a.LookupPacket(src, dst, proto, 0); id != "routing" || act != "accept" {
			t.Fatal(id, act)
		}
		if _, act := a.LookupPacket(src, dst, 17, 0); act != "drop" {
			t.Fatal(act)
		}
	}
}

func TestWANRotation(t *testing.T) {
	h := InlineHardware{RotateWAN: true, Workers: []int{5, 3, 4}, RXQueues: 6}
	if err := h.validateResources(); err != nil {
		t.Fatal(err)
	}
	for i, a := range h.rxPlan() {
		if a.CPU != i+3 || len(a.WANQueues) != 2 {
			t.Fatal(a)
		}
		for j, q := range a.WANQueues {
			if q != (i+2)%3+j*3 || a.Queues[j] != i+j*3 {
				t.Fatal(a)
			}
		}
	}
	h.Workers = h.Workers[:1]
	if h.validateResources() == nil {
		t.Fatal("single worker rotation")
	}
}

func TestFabricTXPlan(t *testing.T) {
	c := fabricFixture()
	h := c.Inline
	h.TXQueues = 4
	p, err := Compile(c)
	if err != nil || strings.Count(p.Startup, "num-rx-queues 2 num-tx-queues 4") != 2 {
		t.Fatal(err, p)
	}
	for _, q := range []int{-1, 1, 65} {
		h.TXQueues = q
		if _, e := Compile(c); e == nil {
			t.Fatalf("invalid TX %d", q)
		}
	}
	h.TXQueues, h.Buffers = 64, 32768
	if _, e := Compile(c); e == nil {
		t.Fatal("insufficient TX buffers")
	}
}

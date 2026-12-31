package dataplane

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
)

func directFixture() DirectConfig {
	a := aclRule("first", 0, "drop")
	a.Name = "deny"
	b := aclRule("second", 53, "accept")
	b.Name = "dns"
	r := aclRule("reply", 8044, "accept")
	r.Name = "return"
	r.Source, r.Destination = a.Destination, a.Source
	fw := policy.Default()
	fw.PacketAudit = true
	fw.Zones[0].Interfaces = []string{"lanp"}
	fw.Zones[1].Interfaces = []string{"wanp"}
	fw.NAT = []policy.NAT{{ID: "out", Name: "SNAT", Type: "snat", Enabled: true, SourceZone: "lan", DestinationZone: "wan", Protocol: "any", TranslatedAddress: "198.51.100.11"}}
	a.SourceZone, a.DestinationZone = "lan", "wan"
	b.SourceZone, b.DestinationZone = "lan", "wan"
	r.SourceZone, r.DestinationZone = "wan", "lan"
	fw.Rules = []policy.Rule{a, r, b}
	return DirectConfig{CPU: 1, Workers: []int{3, 2}, Inside: "192.0.2.1/24", Outside: "198.51.100.10/24", Policy: fw}
}

func TestDirectInterfaceSNAT(t *testing.T) {
	c := directFixture()
	c.InterfaceSNAT = true
	if _, err := CompileDirect(c); err == nil {
		t.Fatal("address does not belong to WAN interface")
	}
	c.Policy.NAT[0].TranslatedAddress = "198.51.100.10"
	p, err := CompileDirect(c)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Prepare, "nat44 add interface address host-wanp") ||
		slices.Contains(p.Prepare, "nat44 add address 198.51.100.10") {
		t.Fatal(p.Prepare)
	}
}

func TestDirectPath(t *testing.T) {
	c := directFixture()
	p, e := CompileDirect(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(p.Startup, "cpu { main-core 1 corelist-workers 2,3 }") || c.Workers[0] != 3 || len(p.Bindings) != 2 || p.Bindings[1].Side != "wan" || p.Bindings[1].Count != 2 {
		t.Fatal("incorrect worker or ACL assignment")
	}
	im := p.Bindings[1].AuditImage()
	if !bytes.HasPrefix(im[8+40:], []byte("first\x00")) || !bytes.HasPrefix(im[8+entrySize+40:], []byte("second\x00")) {
		t.Fatal("rule order changed")
	}
	last := -1
	for _, required := range []string{
		"set interface l2 xconnect host-lanp memif1/0",
		"set interface l2 xconnect memif1/0 host-lanp",
		"set interface ip address memif2/1 192.0.2.1/24",
		"set interface ip address host-wanp 198.51.100.10/24",
		"set nat workers 1",
		"nat44 plugin enable sessions 65536",
		"nat44 add address 198.51.100.11",
		"set interface nat44 in memif2/1 out host-wanp",
		"gfw audit memif1/0 memif2/1",
	} {
		index := slices.Index(p.Prepare, required)
		if index <= last {
			t.Fatalf("missing or out-of-order command %q in %v", required, p.Prepare)
		}
		last = index
	}
	if !slices.Equal(p.Inspect, []string{"gfw policy wan", "gfw policy lan", "gfw return-only lan", "gfw wal-async backlog 32768"}) {
		t.Fatal("missing guard or unexpected L7", p.Inspect)
	}
}

func TestDirectIPSQueues(t *testing.T) {
	for _, count := range []int{0, 1, 2, 4, 8} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			c := directFixture()
			c.IPSQueues = count
			c.Policy.Rules[2].L7 = &l7.Policy{Unknown: "log"}
			p, err := CompileDirect(c)
			if err != nil {
				t.Fatal(err)
			}
			want := count
			if want == 0 {
				want = 2
			}
			if p.IPSQueues != want {
				t.Fatalf("got %d IPS queues, want %d", p.IPSQueues, want)
			}
			if p.L7Bindings != 1 || len(p.L7) == 0 || !slices.Equal(p.Inspect, []string{
				"gfw policy wan", "gfw policy lan", "gfw l7-load", "gfw return-only lan", "gfw wal-async backlog 32768",
			}) {
				t.Fatal("incomplete inspection before activation", p.Inspect)
			}
			var creates, place []string
			for worker, iface := range []string{"memif1/0", "memif2/1"} {
				creates = append(creates, fmt.Sprintf("create interface memif id %d socket-id %d master rx-queues %d tx-queues %d ring-size 8192 buffer-size 2048", worker, worker+1, want, want))
				for q := range want {
					place = append(place,
						fmt.Sprintf("set interface rx-placement %s queue %d worker %d", iface, q, worker),
						fmt.Sprintf("set interface tx-queue %s queue %d threads 0-2", iface, q))
				}
				place = append(place, "set interface tx-hash "+iface+" hash-name gfw-ips-sym")
			}
			place = append(place, "set interface rx-placement host-lanp queue 0 worker 0",
				"set interface rx-placement host-wanp queue 0 worker 1")
			if !slices.Equal(p.Place, place) {
				t.Fatalf("incorrect RX/TX queue placement or hash\ngot %v\nwant %v", p.Place, place)
			}
			var got []string
			for _, cmd := range p.Prepare {
				if strings.HasPrefix(cmd, "create interface memif ") {
					got = append(got, cmd)
				}
				if strings.Contains(cmd, "rx-placement") || strings.Contains(cmd, "tx-queue ") || strings.Contains(cmd, "tx-hash") {
					t.Fatalf("placed queues before memif negotiation: %s", cmd)
				}
			}
			if !slices.Equal(got, creates) {
				t.Fatalf("memif interfaces: got %v, want %v", got, creates)
			}
			for _, phase := range [][]string{{p.Startup}, p.Prepare, p.Place, p.Inspect} {
				for _, cmd := range phase {
					if strings.Contains(cmd, "set interface state host-") ||
						strings.Contains(cmd, "xconnect") && cmd != "set interface l2 xconnect host-lanp memif1/0" && cmd != "set interface l2 xconnect memif1/0 host-lanp" {
						t.Fatalf("bypass or early activation: %s", cmd)
					}
				}
			}
			if !slices.Equal(p.Activate, []string{fmt.Sprintf("gfw ips-credit queues %d", want), "set interface state host-lanp up", "set interface state host-wanp up"}) {
				t.Fatal("unexpected activation", p.Activate)
			}
		})
	}
}

func TestDirectRejectsInvalidQueueCount(t *testing.T) {
	for _, n := range []int{-1, 3, 5, 6, 7, 9, 16, 256} {
		c := directFixture()
		c.IPSQueues = n
		if p, err := CompileDirect(c); err == nil || !reflect.DeepEqual(p, DirectPlan{}) {
			t.Fatalf("invalid IPS queue count %d produced a plan: %+v, %v", n, p, err)
		}
	}
}

func TestDirectRejectsPartialPolicy(t *testing.T) {
	for _, change := range []func(*DirectConfig){
		func(c *DirectConfig) { c.CPU = 0 },
		func(c *DirectConfig) { c.CPU = 1024 },
		func(c *DirectConfig) { c.Workers[0] = 0 },
		func(c *DirectConfig) { c.Workers[1] = 0 },
		func(c *DirectConfig) { c.Workers[1] = c.Workers[0] },
		func(c *DirectConfig) { c.Workers = []int{2} },
		func(c *DirectConfig) { c.Workers = []int{2, 3, 4} },
		func(c *DirectConfig) { c.Policy.NAT = nil },
		func(c *DirectConfig) { c.Policy.NAT[0].Enabled = false },
		func(c *DirectConfig) { c.Policy.NAT[0].Type = "masquerade" },
		func(c *DirectConfig) { c.Policy.NAT[0].TranslatedAddress = "198.51.100.0" },
		func(c *DirectConfig) {
			n := c.Policy.NAT[0]
			n.ID, n.Name, n.TranslatedAddress = "out2", "Second", "198.51.100.12"
			c.Policy.NAT = append(c.Policy.NAT, n)
		},
		func(c *DirectConfig) { c.Policy.NAT[0].Source = "192.0.2.2/32" },
		func(c *DirectConfig) { c.Policy.Rules[0].SourceZone = "" },
		func(c *DirectConfig) { c.Policy.DefaultForward = "accept" },
		func(c *DirectConfig) { c.Policy.Zones[0].Interfaces = []string{"eth0"} },
		func(c *DirectConfig) { c.Workers[0] = c.CPU },
		func(c *DirectConfig) { c.Policy.NAT[0].TranslatedAddress = "198.51.100.10" },
		func(c *DirectConfig) { c.Policy.NAT[0].TranslatedAddress = "192.0.2.4" },
		func(c *DirectConfig) { c.Policy.NAT[0].TranslatedAddress = "198.51.100.255" },
		func(c *DirectConfig) { c.Inside = c.Outside },
		func(c *DirectConfig) { c.Policy.Rules[1].Enabled = false },
		func(c *DirectConfig) { c.Policy.Rules[2].Family = "any" },
		func(c *DirectConfig) { c.Policy.Rules[0].Protocol = "icmp" },
		func(c *DirectConfig) { c.Policy.Rules[0].Action = "reject" },
		func(c *DirectConfig) { c.Policy.Rules[2].Gateway = "other" },
		func(c *DirectConfig) { c.Policy.Rules[2].LogRequired = false },
	} {
		c := directFixture()
		change(&c)
		if p, err := CompileDirect(c); err == nil || !reflect.DeepEqual(p, DirectPlan{}) {
			t.Fatal("invalid configuration produced a usable plan", c)
		}
	}
}

func TestDirectHugePages(t *testing.T) {
	c := directFixture()
	for _, small := range []bool{false, true} {
		c.SmallPages = small
		want := "2M"
		if small {
			want = "default"
		}
		p, err := CompileDirect(c)
		if err != nil || !strings.Contains(p.Startup, "buffers { buffers-per-numa 65536 page-size "+want+" }") {
			t.Fatalf("small=%v startup=%q err=%v", small, p.Startup, err)
		}
	}
}

func TestDirectBurstBounds(t *testing.T) {
	for _, large := range []bool{false, true} {
		c := directFixture()
		c.LargeBurst = large
		frames, backlog := 65536, 32768
		if large {
			frames, backlog = 917504, 524288
		}
		p, err := CompileDirect(c)
		if err != nil || !slices.Contains(p.Prepare, hostRing("lanp", frames)) || !slices.Contains(p.Prepare, hostRing("wanp", frames)) || !slices.Contains(p.Inspect, fmt.Sprintf("gfw wal-async backlog %d", backlog)) {
			t.Fatalf("burst %v: %v, %v", large, p, err)
		}
	}
}

func TestDirectXSK(t *testing.T) {
	c := directFixture()
	original, e := CompileDirect(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []int{1, 2, 4, 8} {
		c.XSKQueues = n
		plan, e := CompileDirect(c)
		if e != nil {
			t.Fatal(e)
		}
		cmds := strings.Join(plan.Prepare, "\n")
		if strings.Contains(plan.Startup, "af_packet") || !strings.Contains(plan.Startup, "af_xdp_plugin.so") ||
			strings.Contains(cmds, "create host-interface") || strings.Count(cmds, " zero-copy") != 2 ||
			!reflect.DeepEqual(original.Bindings, plan.Bindings) || !reflect.DeepEqual(original.Inspect, plan.Inspect) ||
			!reflect.DeepEqual(original.Activate, plan.Activate) || len(plan.Place) != len(original.Place)+2*(n-1) {
			t.Fatalf("unverified transport or different policy: %s", cmds)
		}
	}
	for _, n := range []int{-1, 3, 16} {
		c.XSKQueues = n
		if _, err := CompileDirect(c); err == nil {
			t.Fatal(n)
		}
	}
	c.XSKQueues = 1
	c.SmallPages = true
	if _, err := CompileDirect(c); err == nil {
		t.Fatal("small-page fallback")
	}
}

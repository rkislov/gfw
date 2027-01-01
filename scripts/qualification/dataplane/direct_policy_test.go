package bench

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
)

// Generate the real GFW policy images, using the inside view of both
// directions. No pre-translation outbound address is replaced by a pool IP.
func TestDirectPolicy(t *testing.T) {
	dir := t.TempDir()
	if os.Getenv("GFW_DIRECT_LAB") == "1" && os.Getenv("GFW_AUDIT_LAB") == "isolated" {
		dir = "/run/gfw-fast"
	}
	scale := 0
	if raw := os.Getenv("GFW_LAB_ACL_EXTRA"); raw != "" && raw != "0" {
		n, err := strconv.Atoi(raw)
		if err != nil || n != 10000 && n != 100000 && n != 200000 || os.Getenv("GFW_LAB_LCP") == "1" {
			t.Fatal("bad scale profile")
		}
		scale = n
	}
	fw := policy.Default()
	fw.Rules = make([]policy.Rule, 0, 2*scale+10012)
	fw.PacketAudit = true
	fw.Zones[0].Interfaces = []string{"lanp"}
	fw.Zones[1].Interfaces = []string{"wanp"}
	fw.NAT = []policy.NAT{{ID: "out", Name: "SNAT", Type: "snat", Enabled: true, SourceZone: "lan", DestinationZone: "wan", Protocol: "any", TranslatedAddress: "198.51.100.10"}}
	for _, side := range []string{"wan", "lan"} {
		from := "lan"
		src, dst := "192.0.2.2/32", "198.51.100.2/32"
		if side == "lan" {
			from = "wan"
			src, dst = dst, src
		}
		add := func(id, proto string, port int, action, dns string) {
			r := policy.Rule{SourceZone: from, DestinationZone: side, ID: id, Name: id, Enabled: true, LogRequired: true, Chain: "forward", Family: "ipv4", Protocol: proto, Source: src, Destination: dst, DestinationPort: port, Action: action}
			if dns != "" {
				r.L7 = &l7.Policy{Unknown: "drop", Groups: []l7.Group{{Name: "DNS " + side, Apps: []string{"DNS"}, Action: dns}, {Name: "later", Apps: []string{"DNS"}, Action: "drop"}}}
			}
			fw.Rules = append(fw.Rules, r)
		}
		// Put the background rules in the very UDP bucket used by the
		// load, ahead of the actual match. Each has a distinct witness.
		for i := 0; i < scale; i++ {
			action := "drop"
			if i&1 != 0 {
				action = "accept"
			}
			port := 53
			if side == "lan" {
				port = 0
			}
			add(fmt.Sprintf("scale-%s-%06d", side, i), "udp", port, action, "")
			r := &fw.Rules[len(fw.Rules)-1]
			addr := fmt.Sprintf("10.%d.%d.%d/32", i>>16, (i>>8)&255, i&255)
			if i&2 == 0 {
				r.Destination = addr
				if i&4 != 0 {
					r.Source = "192.0.2.0/24"
					if side == "lan" {
						r.Source = "198.51.100.0/24"
					}
				}
			} else {
				r.Source = addr
				if i&4 != 0 {
					r.Destination = "0.0.0.0/0"
				}
			}
		}
		if side == "wan" {
			for n := 0; n < 10000; n++ {
				action := "drop"
				if n%32 == 31 {
					action = "accept"
				}
				add(fmt.Sprintf("acl%05d", n), "udp", 10000+n, action, "")
			}
			add("dns-deny-wan", "udp", 53, "accept", "drop")
			fw.Rules[len(fw.Rules)-1].Destination = "198.51.100.3/32"
			add("dns-wan", "udp", 53, "accept", "log")
			add("ips-request", "udp", 9002, "accept", "")
			add("ips-response", "udp", 9003, "accept", "")
			add("web", "tcp", 8080, "accept", "")
			if os.Getenv("GFW_LAB_L7_HOSTS") == "1" {
				add("profiles", "tcp", 8444, "accept", "")
			}
			if os.Getenv("GFW_LAB_TLS") == "1" {
				add("tls", "tcp", 443, "accept", "")
			}
		} else {
			add("dns-deny-lan", "udp", 8053, "accept", "drop")
			add("ips-return", "udp", 8054, "accept", "")
			add("dns-lan", "udp", 0, "accept", "allow")
			add("web-reply", "tcp", 0, "accept", "")
		}
	}
	queues := 2
	if v := os.Getenv("GFW_IPS_QUEUES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatal("bad IPS queues")
		}
		queues = n
	}
	xsk := 0
	if v := os.Getenv("GFW_LAB_XSK_QUEUES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || os.Getenv("GFW_LAB_NATIVE") != "1" {
			t.Fatal("strict AF_XDP requires native VPP and a positive queue count")
		}
		xsk = n
	}
	config := dataplane.DirectConfig{LargeBurst: os.Getenv("GFW_LAB_BURST") == "1", SmallPages: os.Getenv("GFW_LAB_SMALL_PAGES") == "1", XSKQueues: xsk, IPSQueues: queues, CPU: 1, Workers: []int{2, 3}, Inside: "192.0.2.1/24", Outside: "198.51.100.1/24", Policy: fw}
	var p dataplane.DirectPlan
	var err error
	var routed dataplane.RoutedLabPlan
	lcp := os.Getenv("GFW_LAB_LCP") == "1"
	if lcp {
		if os.Getenv("GFW_LAB_NATIVE") != "1" || xsk != 0 {
			t.Fatal("LCP is for native AF_PACKET tests only")
		}
		config.Inside = "192.0.2.1/30"
		config.Outside = "10.2.0.4/24"
		config.IPSQueues = 0
		config.Policy.NAT = nil
		for i := range config.Policy.Rules {
			r := &config.Policy.Rules[i]
			if r.SourceZone == "lan" {
				r.Source, r.Destination = "10.50.0.2/32", "10.2.0.15/32"
				if r.ID == "dns-deny-wan" {
					r.Destination = "10.2.0.16/32"
				}
			} else {
				r.Source, r.Destination = "10.2.0.15/32", "10.50.0.2/32"
			}
		}
		routed, err = dataplane.CompileRoutedLab(config, netip.MustParsePrefix("10.50.0.0/24"), netip.MustParseAddr("192.0.2.2"))
		p = routed.DirectPlan
	} else {
		p, err = dataplane.CompileDirect(config)
	}

	if err != nil {
		t.Fatal(err)
	}
	if len(p.Bindings) != 2 || p.L7Bindings != 4 {
		t.Fatal("missing policy")
	}
	if !lcp && os.Getenv("GFW_LAB_NATIVE") == "1" {
		// Native inspection runs on the inside of NAT at LAN device input
		// and LAN output. No external link or IPS queue is attached.
		p.Startup = strings.Replace(p.Startup, "plugin memif_plugin.so { enable } ", "", 1)
		var ports []string
		for _, line := range p.Prepare {
			if xsk > 0 && strings.HasPrefix(line, "create interface af_xdp ") && strings.HasSuffix(line, " zero-copy") {
				ports = append(ports, line)
			} else if xsk == 0 && strings.HasPrefix(line, "create host-interface name ") {
				// Both test links are private veth pairs without a qdisc.
				ports = append(ports, strings.TrimSuffix(line, " qdisc-bypass-disable"))
			}
		}
		if len(ports) != 2 {
			t.Fatal("missing native lab ports")
		}
		p.Prepare = append(ports,
			"set interface mac address host-lanp 02:00:00:00:01:01",
			"set interface mac address host-wanp 02:00:00:00:02:01",
			"set interface ip address host-lanp 192.0.2.1/24",
			"set interface ip address host-wanp 198.51.100.1/24",
			"set nat workers 1", "nat44 plugin enable sessions 65536",
			"nat44 add address 198.51.100.10",
			"set interface nat44 in host-lanp out host-wanp",
			"set interface rx-mode host-lanp polling",
			"set interface rx-mode host-wanp polling",
			"gfw audit host-wanp host-lanp")
		// Avoid the finite nat44-in2out-worker-handoff FIFO. Both RX
		// queues must run on the owner selected by set nat workers.
		p.Place = nil
		for q := range max(1, xsk) {
			p.Place = append(p.Place, fmt.Sprintf("set interface rx-placement host-lanp queue %d worker 1", q),
				fmt.Sprintf("set interface rx-placement host-wanp queue %d worker 1", q))
		}
		p.Activate = []string{"set interface state host-lanp up", "set interface state host-wanp up"}
	}
	lines := func(cmds []string) []byte { return []byte(strings.Join(cmds, "\n") + "\n") }
	images := map[string][]byte{
		"l7": p.L7, "startup": []byte(p.Startup),
		"prepare": lines(p.Prepare), "inspect": lines(p.Inspect), "placement": lines(p.Place), "activate": lines(p.Activate),
	}
	if os.Getenv("GFW_LAB_L7_HOSTS") == "1" {
		raw, err := os.ReadFile("/lab/ndpi-profiles.json")
		if err != nil {
			t.Fatal(err)
		}
		profiles, err := feed.ParseProfiles(raw)
		if err != nil {
			t.Fatal(err)
		}
		actions := map[string]string{"max": "drop", "rutube": "allow", "yandex": "log", "mailru": "drop", "vk": "allow"}
		policy := l7.Policy{Unknown: "drop"}
		for _, p := range profiles {
			if len(p.HostSuffixes) == 0 {
				continue
			}
			policy.Groups = append(policy.Groups, l7.Group{Name: p.ID, Apps: p.Apps, HostSuffixes: p.HostSuffixes, Categories: p.Categories, Action: actions[p.ID]})
		}
		if len(policy.Groups) != 5 {
			t.Fatal("missing host profiles")
		}
		// A later, more specific suffix must not override MAX.
		policy.Groups = append(policy.Groups, l7.Group{Name: "later", Apps: []string{"Override"}, HostSuffixes: []string{"api.max.ru"}, Action: "allow"})
		compile, revision := dataplane.CompileVPPHostShadow, uint64(215)
		if order := os.Getenv("GFW_LAB_L7_APPS"); order != "" {
			compile, revision = dataplane.CompileVPPMixedShadow, 216
			// A custom local domain wins over Github. For Google, reverse the priority.
			policy.Groups = append(policy.Groups, l7.Group{Name: "private", Apps: []string{"Internal"}, HostSuffixes: []string{"api.github.com"}, Action: "log"})
			services := []string{"telegram", "google", "youtube", "whatsapp", "discord", "github"}
			categories := []string{"media", "chat"}
			ids := append(services, categories...)
			if order == "categories" {
				ids = append(categories, services...)
			} else if order != "services" {
				t.Fatal("invalid group order")
			}
			choices := map[string]string{"telegram": "drop", "google": "log", "youtube": "drop", "whatsapp": "log", "discord": "allow", "github": "drop", "media": "allow", "chat": "allow"}
			for _, id := range ids {
				for _, profile := range profiles {
					if profile.ID == id {
						policy.Groups = append(policy.Groups, l7.Group{Name: id, Apps: profile.Apps, Categories: profile.Categories, Action: choices[id]})
					}
				}
			}
			if len(policy.Groups) != 15 {
				t.Fatal("missing service profile")
			}
			policy.Groups = append(policy.Groups, l7.Group{Name: "late-google", Apps: []string{"Late"}, HostSuffixes: []string{"www.google.com"}, Action: "drop"})
		}
		cache := os.Getenv("GFW_LAB_L7_CACHE") == "1"
		defaults := os.Getenv("GFW_LAB_L7_DEFAULTS") == "1"
		if defaults && os.Getenv("GFW_LAB_L7_APPS") == "categories" {
			policy.Unknown = "log"
		}
		if cache {
			revision = 217
		}
		images["profiles"], err = compile(dataplane.VPPBinding{Side: "wan", Rule: "profiles", Policy: policy}, revision)
		if err != nil {
			t.Fatal(err)
		}
		images["linux-profiles"], err = json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		if cache {
			if defaults {
				if policy.Unknown == "log" {
					policy.Unknown = "drop"
				} else {
					policy.Unknown = "log"
				}
			}
			for i := range policy.Groups {
				if g := &policy.Groups[i]; g.Name == "youtube" || g.Name == "media" {
					if g.Action == "allow" {
						g.Action = "drop"
					} else {
						g.Action = "allow"
					}
				}
			}
			images["profiles-next"], err = compile(dataplane.VPPBinding{Side: "wan", Rule: "profiles", Policy: policy}, revision+1)
			if err != nil {
				t.Fatal(err)
			}
			images["linux-profiles-next"], err = json.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if lcp {
		images["mirrors"] = lines(routed.Mirrors)
		images["linux"] = lines(routed.Linux)
		images["install"] = lines([]string{routed.Install})
		images["withdraw"] = lines([]string{routed.Withdraw})
	}
	for _, b := range p.Bindings {
		images[b.Side] = b.AuditImage()
		t.Log(b.Side, b.Count)
	}
	for name, body := range images {
		if len(body) == 0 {
			t.Fatal("empty policy")
		}
		f, e := os.OpenFile(dir+"/policy-"+name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, err = f.Write(body)
		if e = f.Close(); err != nil || e != nil {
			t.Fatal(err, e)
		}
	}
}

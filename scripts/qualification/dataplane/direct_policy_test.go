package bench

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/dataplane"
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
	fw := policy.Default()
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
	p, err := dataplane.CompileDirect(dataplane.DirectConfig{LargeBurst: os.Getenv("GFW_LAB_BURST") == "1", SmallPages: os.Getenv("GFW_LAB_SMALL_PAGES") == "1", IPSQueues: queues, CPU: 1, Workers: []int{2, 3}, Inside: "192.0.2.1/24", Outside: "198.51.100.1/24", Policy: fw})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Bindings) != 2 || p.L7Bindings != 4 {
		t.Fatal("missing policy")
	}
	lines := func(cmds []string) []byte { return []byte(strings.Join(cmds, "\n") + "\n") }
	images := map[string][]byte{
		"l7": p.L7, "startup": []byte(p.Startup),
		"prepare": lines(p.Prepare), "inspect": lines(p.Inspect), "placement": lines(p.Place), "activate": lines(p.Activate),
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

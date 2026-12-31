package bench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

// Additional post-SNAT rules. The primary Linux policy, IPS and audit
// must see even those probes which are dropped later by the egress ACL.
func prepareACL(t *testing.T, plan *dataplane.InlinePlan) func(*traffic.Event) {
	n, err := strconv.Atoi(os.Getenv("GFW_ACL_SIZE"))
	if err != nil || n != 2000 && n != 5000 && n != 10000 && n != 20000 && n != 50000 && n != 100000 {
		t.Fatal("ACL size")
	}
	write := func(name, body string) {
		if err := os.WriteFile("/tmp/"+name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dpi := os.Getenv("GFW_LAB_VPP_L7") == "1"
	if dpi && (os.Getenv("GFW_AF_INLINE") != "1" || os.Getenv("GFW_AUDIT_PROFILE") != "dns" || n != 10000) {
		t.Fatal("native L7 probes require isolated AF_PACKET DNS and ACL size 10000")
	}
	var legs [2]*dataplane.PortACL
	var lists [2]dataplane.EgressRules
	for i, side := range []string{"wan", "lan"} {
		src, dst := "198.51.100.1/32", "198.51.100.2/32"
		if i == 1 {
			src, dst = "198.51.100.2/32", "192.0.2.2/32"
		}
		var rules []policy.Rule
		if i == 0 {
			for j := 0; j < n-1; j++ {
				op := "drop"
				if j%32 == 31 {
					op = "accept"
				}
				rules = append(rules, policy.Rule{ID: fmt.Sprintf("acl%05d", j), Enabled: true, LogRequired: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: src, Destination: dst, DestinationPort: 10000 + j%50000, Action: op})
				if j >= 50000 {
					rules[j].Destination = "198.51.100.3/32"
				}
			}
		}
		if dpi {
			target, port := "198.51.100.3/32", 53
			if i == 1 {
				target, port = dst, 8053
			}
			rules = append(rules, policy.Rule{ID: "vpp-deny-" + side, Enabled: true, LogRequired: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: src, Destination: target, DestinationPort: port, Action: "accept"})
		}
		rules = append(rules, policy.Rule{ID: "pass-" + side, Enabled: true, LogRequired: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: src, Destination: dst, Action: "accept"})
		a, e := dataplane.CompilePortACL(rules)
		if e != nil {
			t.Fatal(e)
		}
		legs[i] = a
		if os.Getenv("GFW_AF_INLINE") == "1" {
			for _, extra := range []policy.Rule{{ID: "deny-udp", Protocol: "udp", Family: "ipv4", Action: "drop"}, {ID: "primary4", Protocol: "any", Family: "ipv4", Action: "accept"}, {ID: "primary6", Protocol: "any", Family: "ipv6", Action: "accept"}} {
				extra.Enabled = true
				extra.LogRequired = true
				extra.Chain = "forward"
				rules = append(rules, extra)
			}
			for j := range rules {
				rules[j].Name = rules[j].ID
				if dpi && (rules[j].ID == "pass-"+side || rules[j].ID == "vpp-deny-"+side) {
					action := "log"
					if i == 1 {
						action = "allow"
					}
					if rules[j].ID == "vpp-deny-"+side {
						action = "drop"
					}
					rules[j].L7 = &l7.Policy{Unknown: "log", Groups: []l7.Group{
						{Name: "DNS " + side, Apps: []string{"dNs"}, Action: action},
						{Name: "later", Apps: []string{"DNS"}, Action: "drop"},
					}}
				}
			}
			lists[i].Rules = rules
		}
	}
	*plan, err = plan.WithACLs(legs[0], legs[1])
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("GFW_AF_INLINE") == "1" {
		if os.Getenv("GFW_PATH") != "vpp" || os.Getenv("GFW_MODULE_ACL") != "1" || os.Getenv("GFW_MULTI_WORKER") != "1" {
			t.Fatal("requires two-worker AF_PACKET and module ACLs")
		}
		fw := policy.Default()
		fw.PacketAudit = true
		profile := dataplane.Config{Engine: "af-packet-inline", CPU: 1, Policy: fw, Inline: &dataplane.InlineHardware{Workers: []int{2, 3}, LAN: lists[1], WAN: lists[0]}}
		profile.Inline.RequireIPS = dpi
		profile.Inline.AFPacketIdle = os.Getenv("GFW_LAB_AF_IDLE") == "1"
		if value := os.Getenv("GFW_LAB_AF_RX"); value != "" {
			frames, err := strconv.Atoi(value)
			if err != nil {
				t.Fatal(err)
			}
			profile.Inline.AFPacketRX = frames
		}
		if os.Getenv("GFW_LAB_DEDICATED_RX") == "1" {
			profile.Inline.Workers = []int{2, 3, 4, 5}
		}
		raw, e := json.Marshal(profile)
		if e != nil {
			t.Fatal(e)
		}
		write("dataplane.json", string(raw))
		active, e := dataplane.Compile(profile)
		if e != nil {
			t.Fatal(e)
		}
		if dpi {
			if len(active.L7Image()) == 0 {
				t.Fatal("missing L7 policy")
			}
			write("policy-l7", string(active.L7Image()))
		}
		for i, binding := range active.Bindings {
			if !bytes.Equal(binding.AuditImage(), plan.Egress[1-i].AuditImage()) {
				t.Fatal("production ACL image differs from the reference", binding.Side)
			}
		}
		plan.Startup = strings.ReplaceAll(active.Startup, dataplane.Socket, "/tmp/audit.sock")
		plan.Startup = strings.ReplaceAll(plan.Startup, dataplane.Dir, "/tmp/vpp-audit")
		plan.Commands = append(active.Interfaces, active.Commands...)
		plan.Activate = active.Activate
		t.Log("verified af-packet-inline profile and both ordered images")
	}
	for _, step := range plan.Egress {
		if os.Getenv("GFW_MODULE_ACL") == "1" {
			write("policy-"+step.Side, string(step.AuditImage()))
		}
		write(step.Side+".acl", step.Create)
		write(step.Side+".attach", step.Attach)
	}
	return func(e *traffic.Event) {
		if e.Protocol != 17 {
			return
		}
		src, dst := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
		leg := 0
		if e.Destination == "198.51.100.3" {
			dst = netip.MustParseAddr(e.Destination)
		}
		if e.Direction == "reply" {
			src, dst = dst, netip.MustParseAddr("192.0.2.2")
			leg = 1
		}
		// Annotation is the expected rule, not a claim that IPS passed the packet.
		e.Rule, _ = legs[leg].Lookup(src, dst, e.DestinationPort)
		e.Revision = 1
	}
}

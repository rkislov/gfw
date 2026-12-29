package bench

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

// Additional post-SNAT rules. The primary Linux policy, IPS and audit
// must see even those probes which are dropped later by the egress ACL.
func prepareACL(t *testing.T, plan *dataplane.InlinePlan) func(*traffic.Event) {
	n, err := strconv.Atoi(os.Getenv("GFW_ACL_SIZE"))
	if err != nil || n != 2000 && n != 10000 && n != 50000 && n != 100000 {
		t.Fatal("ACL size")
	}
	write := func(name, body string) {
		if err := os.WriteFile("/tmp/"+name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var legs [2]*dataplane.PortACL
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
		rules = append(rules, policy.Rule{ID: "pass-" + side, Enabled: true, LogRequired: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: src, Destination: dst, Action: "accept"})
		a, e := dataplane.CompilePortACL(rules)
		if e != nil {
			t.Fatal(e)
		}
		if os.Getenv("GFW_MODULE_ACL") == "1" {
			image, err := a.UDPImage()
			if err != nil {
				t.Fatal(err)
			}
			write("policy-"+side, string(image))
		}
		legs[i] = a
	}
	*plan, err = plan.WithACLs(legs[0], legs[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range plan.Egress {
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

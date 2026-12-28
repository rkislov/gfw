package dataplane

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
)

func aclRule(id string, port int, action string) policy.Rule {
	return policy.Rule{ID: id, Enabled: true, Chain: "forward", Protocol: "udp", Family: "ipv4", Source: "192.0.2.0/24", Destination: "198.51.100.1/32", DestinationPort: port, Action: action, LogRequired: true}
}
func TestPortACLOrder(t *testing.T) {
	a, err := CompilePortACL([]policy.Rule{aclRule("one", 53, "drop"), aclRule("shadow", 53, "accept"), aclRule("rest", 0, "accept"), aclRule("unreachable", 443, "drop")})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		source string
		port   uint16
		id, op string
	}{
		{"192.0.2.1", 53, "one", "drop"}, {"192.0.2.1", 443, "rest", "accept"}, {"192.0.2.1", 0, "rest", "accept"}, {"192.0.3.1", 53, "@default", "drop"},
	} {
		if id, op := a.Lookup(netip.MustParseAddr(c.source), netip.MustParseAddr("198.51.100.1"), c.port); id != c.id || op != c.op {
			t.Fatal(c, id, op)
		}
	}
	nft, err := a.NFT("wan0")
	if err != nil || !strings.Contains(nft, "53 : goto denied") || strings.Contains(nft, "443 :") || strings.Contains(nft, "53 : accept") {
		t.Fatal(err, nft)
	}
	if _, err := a.NFT("bad\nname"); err == nil {
		t.Fatal("interface injection")
	}
	if !strings.HasPrefix(a.VPP(), "set acl-plugin acl deny src 192.0.2.0/24 dst 198.51.100.1/32 proto 17 dport 53, permit ") {
		t.Fatal(a.VPP())
	}
}
func TestPortACLRejectWholeList(t *testing.T) {
	first := aclRule("ok", 22, "accept")
	for _, change := range []func(*policy.Rule){
		func(r *policy.Rule) { r.Source = "::/0" }, func(r *policy.Rule) { r.Source = "192.0.2.1/24" }, func(r *policy.Rule) { r.Destination = "0.0.0.0/0" },
		func(r *policy.Rule) { r.Protocol = "tcp" }, func(r *policy.Rule) { r.DestinationPort = 65536 }, func(r *policy.Rule) { r.ID = first.ID },
		func(r *policy.Rule) { r.LogRequired = false }, func(r *policy.Rule) { r.Enabled = false }, func(r *policy.Rule) { r.Action = "redirect" },
	} {
		r := aclRule("two", 53, "drop")
		change(&r)
		if a, err := CompilePortACL([]policy.Rule{first, r}); a != nil || err == nil {
			t.Fatal(r)
		}
	}
}
func TestPortACLScale(t *testing.T) {
	rules := make([]policy.Rule, 100000)
	for i := range rules {
		rules[i] = aclRule(fmt.Sprint(i), 10000+i%50000, "drop")
		if i >= 50000 {
			rules[i].Destination = "198.51.100.2/32"
			rules[i].Action = "accept"
		}
	}
	a, err := CompilePortACL(rules)
	if err != nil {
		t.Fatal(err)
	}
	if id, op := a.Lookup(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1"), 59999); id != "49999" || op != "drop" {
		t.Fatal(id, op)
	}
	for i, r := range rules {
		id, op := a.Lookup(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr(strings.TrimSuffix(r.Destination, "/32")), uint16(r.DestinationPort))
		if id != r.ID || op != r.Action {
			t.Fatal(i, id, op)
		}
	}
	if _, err := CompilePortACL(append(rules, aclRule("extra", 0, "accept"))); err == nil {
		t.Fatal("oversized ACL")
	}
}

package dataplane

import (
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

// PortACL is a second, stateless, ordered filter on a routed egress leg.
// Its inputs are post-translation tuples. It cannot replace conntrack or IPS.
type PortACL struct {
	src, dst netip.Prefix
	ports    map[uint16]policy.Rule
	ordered  []policy.Rule
	fallback policy.Rule
}

var aclID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

// CompilePortACL rejects the entire list on unsupported semantics. Both
// targets consume exactly the same ordered rules and default to deny.
func CompilePortACL(rules []policy.Rule) (*PortACL, error) {
	if len(rules) == 0 || len(rules) > 50000 {
		return nil, fmt.Errorf("ACL: требуется от 1 до 50000 правил")
	}
	a := &PortACL{ports: make(map[uint16]policy.Rule)}
	seen := map[string]bool{}
	for i, r := range rules {
		s, es := netip.ParsePrefix(r.Source)
		d, ed := netip.ParsePrefix(r.Destination)
		// Whitelist the complete rule shape, including logging and direction.
		want := policy.Rule{ID: r.ID, Name: r.Name, Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: r.Source, Destination: r.Destination, DestinationPort: r.DestinationPort, Action: r.Action, LogRequired: true}
		if !reflect.DeepEqual(r, want) || !aclID.MatchString(r.ID) || seen[r.ID] || r.Action != "accept" && r.Action != "drop" || r.DestinationPort < 0 || r.DestinationPort > 65535 || es != nil || ed != nil || !s.Addr().Is4() || !d.Addr().Is4() || s.Masked() != s || d.Masked() != d || i != 0 && (s != a.src || d != a.dst) {
			return nil, fmt.Errorf("ACL: несовместимое правило %d", i+1)
		}
		a.src, a.dst = s, d
		seen[r.ID] = true
		a.ordered = append(a.ordered, r)
		p := uint16(r.DestinationPort)
		if a.fallback.ID == "" && a.ports[p].ID == "" {
			if p == 0 {
				a.fallback = r
			} else {
				a.ports[p] = r
			}
		}
	}
	return a, nil
}

func (a *PortACL) Lookup(src, dst netip.Addr, port uint16) (string, string) {
	if a.src.Contains(src) && a.dst.Contains(dst) {
		r := a.ports[port]
		if r.ID == "" {
			r = a.fallback
		}
		if r.ID != "" {
			return r.ID, r.Action
		}
	}
	return "@default", "drop"
}

// VPP emits a single ACL transaction. Keep the ports down until its
// returned index, length and attachment have been checked.
func (a *PortACL) VPP() string {
	var b strings.Builder
	b.WriteString("set acl-plugin acl ")
	for _, r := range a.ordered {
		op := "deny"
		if r.Action == "accept" {
			op = "permit"
		}
		fmt.Fprintf(&b, "%s src %s dst %s proto 17", op, a.src, a.dst)
		if r.DestinationPort != 0 {
			fmt.Fprintf(&b, " dport %d", r.DestinationPort)
		}
		b.WriteString(", ")
	}
	// Non-UDP packets remain under the mandatory primary GFW policy.
	b.WriteString("deny src 0.0.0.0/0 dst 0.0.0.0/0 proto 17, permit src 0.0.0.0/0 dst 0.0.0.0/0, permit src ::/0 dst ::/0\n")
	return b.String()
}

func (a *PortACL) NFT(iface string) (string, error) {
	if !aclID.MatchString(iface) || len(iface) > 15 {
		return "", fmt.Errorf("ACL: интерфейс")
	}
	// Index the first matching rule per port. A linear traversal of 50k
	// rules on reinjection would stall the inline IPS queue.
	var b strings.Builder
	name := "udp_" + strings.ReplaceAll(iface, "-", "_")
	base := fmt.Sprintf("add rule inet audit_acl leg oifname %q ip saddr %s ip daddr %s meta l4proto udp", iface, a.src, a.dst)
	action := func(r policy.Rule) string {
		if r.Action == "accept" {
			return "accept"
		}
		return "goto denied"
	}
	if len(a.ports) > 0 {
		fmt.Fprintf(&b, "add map inet audit_acl %s { type inet_service : verdict; }\n", name)
		entries := make([]string, 0, 512)
		flush := func() {
			if len(entries) > 0 {
				fmt.Fprintf(&b, "add element inet audit_acl %s { %s }\n", name, strings.Join(entries, ", "))
				entries = entries[:0]
			}
		}
		for _, r := range a.ordered {
			if a.ports[uint16(r.DestinationPort)].ID != r.ID {
				continue
			}
			entries = append(entries, fmt.Sprintf("%d : %s", r.DestinationPort, action(r)))
			if len(entries) == cap(entries) {
				flush()
			}
		}
		flush()
		fmt.Fprintf(&b, "%s udp dport vmap @%s\n", base, name)
	}
	fmt.Fprintf(&b, "%s counter %s\n", base, action(a.fallback))
	fmt.Fprintf(&b, "add rule inet audit_acl leg oifname %q meta nfproto ipv4 meta l4proto udp goto denied\n", iface)
	return b.String(), nil
}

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
	candidates   map[packetKey][]int
	schedules    map[string]policy.Schedule
	entries      []entry
	src          netip.Prefix
	bits         int
	blocks       map[netip.Prefix]*portBlock
	destinations []netip.Prefix
	ordered      []policy.Rule
}
type portBlock struct {
	ports    map[uint16]policy.Rule
	ordered  []policy.Rule
	fallback policy.Rule
}

var aclID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

// CompilePortACL rejects the entire list on unsupported semantics. Both
// targets consume exactly the same ordered rules and default to deny.
func CompilePortACL(rules []policy.Rule) (*PortACL, error) {
	if len(rules) == 0 || len(rules) > 100000 {
		return nil, fmt.Errorf("ACL: требуется от 1 до 100000 правил")
	}
	a := &PortACL{blocks: make(map[netip.Prefix]*portBlock)}
	seen := map[string]bool{}
	for i, r := range rules {
		s, es := netip.ParsePrefix(r.Source)
		d, ed := netip.ParsePrefix(r.Destination)
		// Whitelist the complete rule shape, including logging and direction.
		want := policy.Rule{ID: r.ID, Name: r.Name, Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Source: r.Source, Destination: r.Destination, DestinationPort: r.DestinationPort, Action: r.Action, LogRequired: true}
		if !reflect.DeepEqual(r, want) || !aclID.MatchString(r.ID) || seen[r.ID] || r.Action != "accept" && r.Action != "drop" || r.DestinationPort < 0 || r.DestinationPort > 65535 || es != nil || ed != nil || !s.Addr().Is4() || !d.Addr().Is4() || s.Masked() != s || d.Masked() != d || i != 0 && (s != a.src || d.Bits() != a.bits) {
			return nil, fmt.Errorf("ACL: несовместимое правило %d", i+1)
		}
		// Equal prefix lengths make the destination sets disjoint. Only
		// rules within one block can shadow each other.
		a.src, a.bits = s, d.Bits()
		b := a.blocks[d]
		if b == nil {
			if len(a.blocks) >= 256 {
				return nil, fmt.Errorf("ACL: более 256 сетей назначения")
			}
			b = &portBlock{ports: make(map[uint16]policy.Rule)}
			a.blocks[d] = b
			a.destinations = append(a.destinations, d)
		}
		b.ordered = append(b.ordered, r)
		seen[r.ID] = true
		a.ordered = append(a.ordered, r)
		p := uint16(r.DestinationPort)
		if b.fallback.ID == "" && b.ports[p].ID == "" {
			if p == 0 {
				b.fallback = r
			} else {
				b.ports[p] = r
			}
		}
	}
	return a, nil
}

func (a *PortACL) Lookup(src, dst netip.Addr, port uint16) (string, string) {
	if len(a.entries) > 0 {
		return a.LookupPacket(src, dst, 17, port)
	}
	if b := a.blocks[netip.PrefixFrom(dst, a.bits).Masked()]; b != nil && a.src.Contains(src) && dst.Is4() {
		r := b.ports[port]
		if r.ID == "" {
			r = b.fallback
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
	if len(a.entries) > 0 {
		return a.orderedVPP()
	}
	var b strings.Builder
	b.WriteString("set acl-plugin acl ")
	for _, r := range a.ordered {
		op := "deny"
		if r.Action == "accept" {
			op = "permit"
		}
		fmt.Fprintf(&b, "%s src %s dst %s proto 17", op, a.src, r.Destination)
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
	if len(a.entries) > 0 {
		if len(a.schedules) > 0 {
			return "", fmt.Errorf("расписание выходной ACL требует модуля GFW VPP. Для Linux задайте расписание в основной политике")
		}
		return a.orderedNFT(iface), nil
	}
	// Index the first matching rule per port. A linear traversal of 50k
	// rules on reinjection would stall the inline IPS queue.
	var b strings.Builder
	for i, dst := range a.destinations {
		block := a.blocks[dst]
		name := fmt.Sprintf("udp_%s_%d", strings.ReplaceAll(iface, "-", "_"), i)
		base := fmt.Sprintf("add rule inet audit_acl leg oifname %q ip saddr %s ip daddr %s meta l4proto udp", iface, a.src, dst)
		action := func(r policy.Rule) string {
			if r.Action == "accept" {
				return "accept"
			}
			return "goto denied"
		}
		if len(block.ports) > 0 {
			fmt.Fprintf(&b, "add map inet audit_acl %s { type inet_service : verdict; }\n", name)
			entries := make([]string, 0, 512)
			flush := func() {
				if len(entries) > 0 {
					fmt.Fprintf(&b, "add element inet audit_acl %s { %s }\n", name, strings.Join(entries, ", "))
					entries = entries[:0]
				}
			}
			for _, r := range block.ordered {
				if block.ports[uint16(r.DestinationPort)].ID != r.ID {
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
		fmt.Fprintf(&b, "%s counter %s\n", base, action(block.fallback))
	}
	fmt.Fprintf(&b, "add rule inet audit_acl leg oifname %q meta nfproto ipv4 meta l4proto udp goto denied\n", iface)
	return b.String(), nil
}

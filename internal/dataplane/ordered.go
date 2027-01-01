package dataplane

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

// A separate post-NAT list for one egress leg. Primary inspection, NAT,
// routing and logging are mandatory in Linux, including on an ACL permit.
type EgressRules struct {
	Rules     []policy.Rule         `json:"rules"`
	Addresses []policy.AddressGroup `json:"address_groups"`
	Services  []policy.ServiceGroup `json:"service_groups"`
}
type entry struct {
	src, dst   netip.Prefix
	proto      uint8
	port       uint16
	id, action string
}

// Keep in sync with deploy/vpp/gfw_acl_index.h (plus three service entries).
const maxEntries = policy.DirectLegLimit

// Decompose the complement of the union, not the union of complements.
// Sorted canonical prefixes permit single-pass subtree pruning.
func expandNetworks(items []string, ipv6, invert bool) ([]netip.Prefix, error) {
	root := netip.MustParsePrefix("0.0.0.0/0")
	if ipv6 {
		root = netip.MustParsePrefix("::/0")
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("пустая группа адресов")
	}
	var nets []netip.Prefix
	for _, s := range items {
		if s == "" {
			s = root.String()
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Masked() != p || p.Addr().Is6() != ipv6 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("неверная сеть ACL %s", s)
		}
		nets = append(nets, p)
	}
	if !invert {
		return nets, nil
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	var walk func(netip.Prefix, []netip.Prefix)
	walk = func(p netip.Prefix, n []netip.Prefix) {
		if len(out) > maxEntries {
			return
		}
		if len(n) == 0 {
			out = append(out, p)
			return
		}
		if n[0] == p {
			return
		}
		bit := p.Bits()
		left := netip.PrefixFrom(p.Addr(), bit+1)
		raw := p.Addr().AsSlice()
		raw[bit/8] |= 128 >> uint(bit%8)
		addr, _ := netip.AddrFromSlice(raw)
		right := netip.PrefixFrom(addr, bit+1)
		i := sort.Search(len(n), func(i int) bool { return n[i].Addr().Compare(addr) >= 0 })
		walk(left, n[:i])
		walk(right, n[i:])
	}
	walk(root, nets)
	if len(out) == 0 || len(out) > maxEntries {
		return nil, fmt.Errorf("инверсия исключает все адреса или превышает предел ACL")
	}
	return out, nil
}

func CompileEgress(list EgressRules) (*PortACL, error) {
	return compileLeg(list, false)
}

func compileLeg(list EgressRules, native bool) (*PortACL, error) {
	validate, limit := policy.ValidateEgress, 100000
	if native {
		validate, limit = policy.ValidateDirect, maxEntries
	}
	if len(list.Rules) > limit {
		return nil, fmt.Errorf("не более %d правил ACL", limit)
	}
	c := policy.Default()
	c.PacketAudit = true
	c.Rules, c.AddressGroups, c.ServiceGroups = list.Rules, list.Addresses, list.Services
	if err := validate(c); err != nil {
		return nil, err
	}
	get := func(group, direct string, v6, invert bool) ([]netip.Prefix, error) {
		if group == "" {
			return expandNetworks([]string{direct}, v6, invert)
		}
		for _, g := range list.Addresses {
			if g.ID == group && len(g.Sources) == 0 {
				return expandNetworks(g.Networks, v6, invert)
			}
		}
		return nil, fmt.Errorf("нужна статическая группа %s", group)
	}
	a := &PortACL{entries: make([]entry, 0, len(list.Rules))}
	for _, r := range list.Rules {
		if !r.Enabled {
			continue
		}
		want := policy.Rule{ID: r.ID, Name: r.Name, Enabled: true, Chain: "forward", Family: r.Family, Protocol: r.Protocol, Source: r.Source, Destination: r.Destination, DestinationPort: r.DestinationPort, SourceGroup: r.SourceGroup, DestinationGroup: r.DestinationGroup, Service: r.Service, SourceInvert: r.SourceInvert, DestinationInvert: r.DestinationInvert, Action: r.Action, LogRequired: true, Groups: r.Groups, Separator: r.Separator, Schedule: r.Schedule}
		if !reflect.DeepEqual(r, want) || r.Action == "reject" || !aclID.MatchString(r.ID) {
			return nil, fmt.Errorf("правило %s несовместимо с выходной ACL", r.ID)
		}
		if s := r.Schedule; s != nil {
			if s.Timezone != "UTC" || s.ResetStates {
				return nil, fmt.Errorf("правило %s: для выходной ACL требуется UTC без сброса состояний", r.ID)
			}
			if a.schedules == nil {
				a.schedules = map[string]policy.Schedule{}
			}
			snapshot := *s
			snapshot.Days = slices.Clone(s.Days)
			if s.Expires != nil {
				t := *s.Expires
				snapshot.Expires = &t
			}
			if s.NotBefore != nil {
				t := *s.NotBefore
				snapshot.NotBefore = &t
			}
			a.schedules[r.ID] = snapshot
			r.Schedule = nil
		}
		// Expand at the original position, never partition by family or action.
		families := []string{r.Family}
		if r.Family == "any" {
			families = []string{"ipv4", "ipv6"}
		}
		for _, family := range families {
			r.Family = family
			src, err := get(r.SourceGroup, r.Source, r.Family == "ipv6", r.SourceInvert)
			if err != nil {
				return nil, err
			}
			dst, err := get(r.DestinationGroup, r.Destination, r.Family == "ipv6", r.DestinationInvert)
			if err != nil {
				return nil, err
			}
			single := c
			rr := r
			rr.SourceGroup, rr.DestinationGroup = "", ""
			rr.SourceInvert, rr.DestinationInvert = false, false
			single.Rules = []policy.Rule{rr}
			ports, err := single.StaticTransit(limit - len(a.entries))
			if err != nil {
				return nil, err
			}
			if len(ports) == 0 || len(src) > (limit-len(a.entries))/len(dst)/len(ports) {
				return nil, fmt.Errorf("после раскрытия групп более %d записей ACL", limit)
			}
			for _, p := range ports {
				proto, ok := map[string]uint8{"any": 0, "tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "ospf": 89, "vrrp": 112}[p.Protocol]
				if !ok {
					return nil, fmt.Errorf("протокол %s не поддерживается", p.Protocol)
				}
				for _, s := range src {
					for _, d := range dst {
						a.entries = append(a.entries, entry{s, d, proto, uint16(p.DestinationPort), r.ID, r.Action})
					}
				}
			}
		}
	}
	if len(a.entries) == 0 {
		return nil, fmt.Errorf("нет активных правил ACL")
	}
	a.candidates = make(map[packetKey][]int)
	for i, e := range a.entries {
		k := packetKey{e.src.Addr().Is6(), e.proto, e.port}
		a.candidates[k] = append(a.candidates[k], i)
	}
	return a, nil
}

type packetKey struct {
	v6    bool
	proto uint8
	port  uint16
}

func (a *PortACL) LookupPacket(src, dst netip.Addr, proto uint8, port uint16) (string, string) {
	return a.LookupPacketAt(src, dst, proto, port, time.Now())
}
func (a *PortACL) LookupPacketAt(src, dst netip.Addr, proto uint8, port uint16, now time.Time) (string, string) {
	if len(a.entries) == 0 {
		if proto == 17 && src.Is4() && dst.Is4() {
			return a.Lookup(src, dst, port)
		}
		return "@primary", "accept"
	}
	// Independent reference for VPP tuple lookup in gfw_acl_index.h. An earlier
	// wildcard must always take precedence over a later exact match.
	v6 := src.Is6()
	var lists [3][]int
	lists[0] = a.candidates[packetKey{v6, 0, 0}]
	if proto != 0 {
		lists[1] = a.candidates[packetKey{v6, proto, 0}]
	}
	if port != 0 && (proto == 6 || proto == 17) {
		lists[2] = a.candidates[packetKey{v6, proto, port}]
	}
	for {
		best, which := len(a.entries), -1
		for i, list := range lists {
			if len(list) > 0 && list[0] < best {
				best, which = list[0], i
			}
		}
		if which < 0 {
			break
		}
		lists[which] = lists[which][1:]
		e := a.entries[best]
		if (e.proto == 0 || proto == e.proto) && (e.port == 0 || port == e.port) && e.src.Contains(src) && e.dst.Contains(dst) {
			if s, ok := a.schedules[e.id]; ok && !s.Active(now) {
				continue
			}
			return e.id, e.action
		}
	}
	return "@default", "drop"
}

func (a *PortACL) orderedVPP() string {
	var b strings.Builder
	b.WriteString("set acl-plugin acl ")
	for _, e := range a.entries {
		action := "deny"
		// The static input filter must allow both outcomes to reach the
		// mandatory output module. Only that module can evaluate UTC time.
		if _, timed := a.schedules[e.id]; timed || e.action == "accept" {
			action = "permit"
		}
		fmt.Fprintf(&b, "%s src %s dst %s", action, e.src, e.dst)
		if e.proto != 0 {
			fmt.Fprintf(&b, " proto %d", e.proto)
		}
		if e.port != 0 {
			fmt.Fprintf(&b, " dport %d", e.port)
		}
		b.WriteString(", ")
	}
	b.WriteString("deny src 0.0.0.0/0 dst 0.0.0.0/0, deny src ::/0 dst ::/0\n")
	return b.String()
}

func (a *PortACL) orderedNFT(iface string) string {
	var b strings.Builder
	for _, e := range a.entries {
		family := "ip"
		if e.src.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&b, "add rule inet audit_acl leg oifname %q %s saddr %s %s daddr %s", iface, family, e.src, family, e.dst)
		if e.proto != 0 {
			fmt.Fprintf(&b, " meta l4proto %d", e.proto)
		}
		if e.port != 0 {
			fmt.Fprintf(&b, " th dport %d", e.port)
		}
		action := "goto denied"
		if e.action == "accept" {
			action = "accept"
		}
		fmt.Fprintf(&b, " counter %s comment %q\n", action, e.id)
	}
	fmt.Fprintf(&b, "add rule inet audit_acl leg oifname %q goto denied\n", iface)
	return b.String()
}
func (a *PortACL) count() int {
	if len(a.entries) > 0 {
		return len(a.entries) + 2
	}
	if len(a.ordered) > 0 {
		return len(a.ordered) + 3
	}
	return 0
}

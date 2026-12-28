//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"

	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Leave the static main table intact. A gateway table is always available to
// locally bound probes, including while its next hop is excluded from ECMP.
const (
	wanProto = 242
	wanTable = 42200
	wanPref  = 32000
)

type wanPlan struct {
	routes []netlink.Route
	rules  []netlink.Rule
}

func wanFamily(f int) int {
	if f == 6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}
func wanRule(f, offset, table int) netlink.Rule {
	r := netlink.NewRule()
	r.Protocol = wanProto
	r.Family = wanFamily(f)
	r.Priority = wanPref + offset
	r.Table = table
	return *r
}
func wanPrefix(s string) *net.IPNet {
	if s == "" {
		return nil
	}
	_, n, _ := net.ParseCIDR(s)
	if n != nil {
		if b, _ := n.Mask.Size(); b == 0 {
			return nil
		}
	}
	return n
}
func buildWANPlan(c netconfig.Config, h []wanHealth) (wanPlan, error) {
	var p wanPlan
	copyWAN := *c.MultiWAN
	copyWAN.WANs = slices.Clone(copyWAN.WANs)
	m := &copyWAN
	if len(h) != len(m.WANs) {
		return p, errors.New("изменился состав шлюзов")
	}
	links := c.Map()
	indexes := make([]int, len(h))
	families := map[int]bool{}
	for i, w := range m.WANs {
		h[i].Active = false
		h[i].Groups = nil
		families[w.Family()] = true
		l, e := netlink.LinkByName(w.Interface)
		if e != nil {
			var missing netlink.LinkNotFoundError
			if !errors.As(e, &missing) {
				return p, e
			}
		} else if l.Attrs().Flags&net.FlagUp != 0 {
			indexes[i] = l.Attrs().Index
			if w.Gateway == "auto" {
				routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{LinkIndex: indexes[i], Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
				if err != nil {
					return p, err
				}
				addr, err := netlink.AddrList(l, unix.AF_INET)
				if err != nil {
					return p, err
				}
				link := links[w.Interface]
				link.Addresses = nil
				for _, a := range addr {
					if a.IP.IsGlobalUnicast() {
						link.Addresses = append(link.Addresses, a.IPNet.String())
					}
				}
				links[w.Interface] = link
				gw, ok := dynamicNextHop(routes, w.Interface == netconfig.PPPName)
				if !ok || len(link.Addresses) == 0 {
					indexes[i] = 0
					h[i].Gateway = "auto"
				} else {
					m.WANs[i].Gateway = gw
					h[i].Gateway = gw
					if gw == "" {
						h[i].Gateway = "PPPoE"
					}
				}
			}
		}
		if indexes[i] == 0 {
			h[i].State = "down"
			h[i].Successes = 0
			h[i].Error = "Интерфейс выключен или отсутствует"
			if w.Gateway == "auto" {
				h[i].Error = "Ожидание адреса и маршрута DHCP или PPPoE"
			}
		}
	}
	addRoute := func(f, table int, chosen []int) {
		bits := 32
		if f == 6 {
			bits = 128
		}
		dst := net.IPNet{IP: make(net.IP, bits/8), Mask: net.CIDRMask(0, bits)}
		r := netlink.Route{Dst: &dst, Family: wanFamily(f), Protocol: wanProto, Table: table, Priority: 100, Type: unix.RTN_UNICAST}
		if len(chosen) == 0 {
			r.Type = unix.RTN_UNREACHABLE
		}
		for _, i := range chosen {
			w := m.WANs[i]
			gw := net.ParseIP(w.Gateway)
			if len(chosen) == 1 {
				r.LinkIndex = indexes[i]
				r.Gw = gw
			} else {
				r.MultiPath = append(r.MultiPath, &netlink.NexthopInfo{LinkIndex: indexes[i], Gw: gw, Hops: w.Weight - 1})
			}
		}
		p.routes = append(p.routes, r)
	}
	for _, f := range []int{4, 6} {
		if !families[f] {
			continue
		}
		// Connected networks, VPNs and more specific static routes keep precedence.
		main := wanRule(f, 0, unix.RT_TABLE_MAIN)
		main.SuppressPrefixlen = 0
		p.rules = append(p.rules, main)
		marked := func(pos, table int, key string) {
			rule := wanRule(f, 10+pos, table)
			mask := uint32(0xffffffff)
			rule.Mark = policy.GatewayMark(key)
			rule.Mask = &mask
			p.rules = append(p.rules, rule)
		}
		sourcePref := 40
		for i, w := range m.WANs {
			if w.Family() != f {
				continue
			}
			marked(i, wanTable+i, "wan:"+w.Interface)
			if indexes[i] == 0 {
				addRoute(f, wanTable+i, nil)
				continue
			}
			table := wanTable + i
			addRoute(f, table, []int{i})
			probe := wanRule(f, 1+i, table)
			probe.IifName = "lo"
			probe.OifName = w.Interface
			p.rules = append(p.rules, probe)
			// Replies from an address owned by this WAN return via the same uplink.
			for _, address := range links[w.Interface].Addresses {
				a, _ := netip.ParsePrefix(address)
				if a.Addr().Is4() != (f == 4) {
					continue
				}
				if sourcePref >= 400 {
					return p, errors.New("слишком много адресов WAN")
				}
				r := wanRule(f, sourcePref, table)
				sourcePref++
				r.IifName = "lo"
				r.Src = wanPrefix(netip.PrefixFrom(a.Addr(), a.Addr().BitLen()).String())
				p.rules = append(p.rules, r)
			}
		}
		tables := map[string]int{}
		for i, g := range m.Groups {
			if g.Family != f {
				continue
			}
			selected := selectWAN(m, h, f, &g)
			if g.SDWAN != nil {
				for j := range h {
					if st, ok := h[j].sla[g.Name]; ok {
						st.selected = slices.Contains(selected, j)
						h[j].sla[g.Name] = st
					}
				}
			}
			for _, j := range selected {
				h[j].Groups = append(h[j].Groups, g.Name)
			}
			tables[g.Name] = wanTable + 8 + i
			marked(8+i, tables[g.Name], "group:"+g.Name)
			addRoute(f, tables[g.Name], selected)
		}
		for i, policy := range m.Policies {
			table, ok := tables[policy.Group]
			if !ok {
				continue
			}
			r := wanRule(f, 400+i, table)
			r.IifName = policy.Interface
			r.Src = wanPrefix(policy.Source)
			r.Dst = wanPrefix(policy.Destination)
			r.IPProto = map[string]int{"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP}[policy.Protocol]
			if policy.Port != 0 {
				r.Dport = netlink.NewRulePortRange(uint16(policy.Port), uint16(policy.Port))
			}
			p.rules = append(p.rules, r)
		}
		selected := selectWAN(m, h, f, nil)
		for _, i := range selected {
			h[i].Active = true
		}
		addRoute(f, wanTable+24, selected)
		p.rules = append(p.rules, wanRule(f, 530, wanTable+24))
	}
	return p, nil
}

func wanOwnedTable(t int) bool { return t >= wanTable && t <= wanTable+24 }
func preflightWAN() error {
	_, err := readWANPlan(true)
	return err
}
func readWANPlan(checkConflicts bool) (wanPlan, error) {
	var p wanPlan
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, e := netlink.RuleList(family)
		if e != nil {
			return p, e
		}
		for _, r := range rules {
			reserved := r.Priority >= wanPref && r.Priority <= wanPref+530
			if reserved && r.Protocol == wanProto && (wanOwnedTable(r.Table) || r.Table == unix.RT_TABLE_MAIN) {
				p.rules = append(p.rules, r)
			} else if checkConflicts && (reserved || wanOwnedTable(r.Table)) {
				return p, fmt.Errorf("конфликт с внешним правилом %d, таблица %d", r.Priority, r.Table)
			}
		}
	}
	routes, e := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if e != nil {
		return p, e
	}
	for _, r := range routes {
		if !wanOwnedTable(r.Table) {
			continue
		}
		if r.Protocol != wanProto {
			if checkConflicts {
				return p, fmt.Errorf("таблица %d уже занята", r.Table)
			}
			continue
		}
		p.routes = append(p.routes, r)
	}
	return p, nil
}

func sameWANRoute(a, b netlink.Route) bool {
	if a.Family != b.Family || a.Table != b.Table || a.Type != b.Type || a.Priority != b.Priority {
		return false
	}
	if a.Type == unix.RTN_UNREACHABLE {
		return true
	}
	if a.LinkIndex != b.LinkIndex || !a.Gw.Equal(b.Gw) || len(a.MultiPath) != len(b.MultiPath) {
		return false
	}
	for i, x := range a.MultiPath {
		y := b.MultiPath[i]
		if x.LinkIndex != y.LinkIndex || !x.Gw.Equal(y.Gw) || x.Hops != y.Hops {
			return false
		}
	}
	return true
}
func hasWANRule(p wanPlan, r netlink.Rule) bool {
	return slices.ContainsFunc(p.rules, func(v netlink.Rule) bool {
		if v.Priority != r.Priority || v.Family != r.Family {
			return false
		}
		// Netlink dumps use 4-byte IPv4 addresses.
		if v.Src.String() != r.Src.String() || v.Dst.String() != r.Dst.String() {
			return false
		}
		v.Src = nil
		v.Dst = nil
		r.Src = nil
		r.Dst = nil
		return reflect.DeepEqual(v, r)
	})
}
func reconcileWAN(old, next wanPlan) error {
	for _, r := range next.routes {
		if slices.ContainsFunc(old.routes, func(v netlink.Route) bool { return sameWANRoute(v, r) }) {
			continue
		}
		if err := netlink.RouteReplace(&r); err != nil {
			return fmt.Errorf("маршрут %d: %w", r.Table, err)
		}
	}
	for _, r := range old.rules {
		if !hasWANRule(next, r) {
			if err := netlink.RuleDel(&r); err != nil {
				return fmt.Errorf("удаление правила %d: %w", r.Priority, err)
			}
		}
	}
	for _, r := range next.rules {
		if !hasWANRule(old, r) {
			if err := netlink.RuleAdd(&r); err != nil {
				return fmt.Errorf("установка правила %d: %w", r.Priority, err)
			}
		}
	}
	for _, r := range old.routes {
		if slices.ContainsFunc(next.routes, func(v netlink.Route) bool { return v.Family == r.Family && v.Table == r.Table }) {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	return nil
}
func installWAN(next wanPlan) error {
	before, err := readWANPlan(len(next.rules) > 0)
	if err != nil {
		return err
	}
	if err = reconcileWAN(before, next); err != nil {
		partial, e := readWANPlan(false)
		if e == nil {
			e = reconcileWAN(partial, before)
		}
		return errors.Join(err, e)
	}
	return nil
}

func dynamicNextHop(routes []netlink.Route, ppp bool) (string, bool) {
	best := -1
	gw := ""
	for _, r := range routes {
		if r.Dst != nil {
			if bits, _ := r.Dst.Mask.Size(); bits != 0 {
				continue
			}
		}
		if r.Type != unix.RTN_UNICAST || len(r.MultiPath) > 0 || (best >= 0 && r.Priority >= best) {
			continue
		}
		if !ppp && r.Protocol != unix.RTPROT_DHCP && r.Protocol != unix.RTPROT_BOOT {
			continue
		}
		if ppp && r.Protocol != unix.RTPROT_BOOT && r.Protocol != unix.RTPROT_STATIC && r.Protocol != unix.RTPROT_KERNEL {
			continue
		}
		if len(r.Gw) == 0 && ppp {
			gw = ""
		} else if r.Gw.To4() != nil && r.Gw.IsGlobalUnicast() {
			gw = r.Gw.String()
		} else {
			continue
		}
		best = r.Priority
	}
	return gw, best >= 0
}

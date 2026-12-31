package dataplane

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

const any4 = "0.0.0.0/0"
const deny = "deny src " + any4 + " dst " + any4

// Compile is all-or-nothing. The separate transit policy has exactly two
// ports, default drop and no implicit Linux INPUT/OUTPUT policy.
func Compile(c Config) (Plan, error) {
	if c.Engine == "dpdk-inline" || c.Engine == afInline {
		return c.fabricPlan()
	}
	if c.Inline != nil {
		return Plan{}, fmt.Errorf("выходные ACL требуют dpdk-inline или af-packet-inline")
	}
	p, e := c.ports()
	if e != nil {
		return Plan{}, e
	}
	if e = c.routes(&p); e != nil {
		return Plan{}, e
	}
	if e = policy.Validate(c.Policy); e != nil {
		return Plan{}, e
	}
	fw := c.Policy
	if fw.PacketAudit {
		return Plan{}, fmt.Errorf("аудит требует транзита через Linux")
	}
	if fw.Quarantine != nil || fw.Flowtable != nil {
		return Plan{}, fmt.Errorf("карантин и flowtable требуют Linux")
	}
	sides := map[string]int{}
	for _, z := range fw.Zones {
		if len(z.Interfaces) == 1 {
			switch z.Interfaces[0] {
			case "fast0":
				sides[z.ID] = 0
			case "fast1":
				sides[z.ID] = 1
			}
		}
	}
	side := func(id string, n int) bool { i, ok := sides[id]; return ok && i == n }
	// ACL reflection is scoped to the interface. Check both directions
	// on the inside port. Guard the outside separately against hairpin routing.
	var lists [2][]string
	pair, _ := links(c)
	inside := []string{pair[0].Masked().String()}
	for _, r := range c.Routes {
		if pair[0].Contains(netip.MustParseAddr(r.Via)) {
			if r.Prefix == any4 {
				return Plan{}, fmt.Errorf("основной маршрут должен идти через fast1")
			}
			inside = append(inside, r.Prefix)
		}
	}
	var guard []string
	for _, dst := range inside {
		lists[0] = append(lists[0], "deny src "+any4+" dst "+dst)
		guard = append(guard, "permit src "+any4+" dst "+dst)
	}
	denies, e := denyFeed(fw.SecurityFeed)
	if e != nil {
		return Plan{}, e
	}
	for i := range lists {
		lists[i] = append(lists[i], denies...)
	}
	nat := false
	for _, n := range fw.NAT {
		if !n.Enabled {
			continue
		}
		if nat || n.TranslatedPort != 0 || n.Hairpin || n.AllowForward || !fw.Stateful || !side(n.SourceZone, 0) || !side(n.DestinationZone, 1) || n.Protocol != "any" || n.Source != "" || n.Destination != "" || n.DestinationPort != 0 || n.Type != "snat" && n.Type != "masquerade" {
			return Plan{}, fmt.Errorf("NAT %s: поддерживается одно общее правило SNAT или Masquerade fast0 → fast1", n.ID)
		}
		nat = true
		p.Commands = append(p.Commands, "nat44 plugin enable sessions 65536", "set interface nat44 in "+p.Ports[0]+" out "+p.Ports[1])
		if n.Type == "masquerade" {
			guard = append(guard, "permit src "+any4+" dst "+pair[1].Addr().String()+"/32")
			p.Commands = append(p.Commands, "nat44 add interface address "+p.Ports[1])
		} else {
			addr, err := netip.ParseAddr(n.TranslatedAddress)
			if err != nil || !validIP(addr) || !usable(pair[1], addr) || addr == pair[1].Addr() {
				return Plan{}, fmt.Errorf("нужен отдельный адрес SNAT в сети fast1")
			}
			guard = append(guard, "permit src "+any4+" dst "+addr.String()+"/32")
			p.Commands = append(p.Commands, "nat44 add address "+addr.String())
		}
	}
	rules, err := fw.StaticTransit(128)
	if err != nil {
		return Plan{}, err
	}
	for _, r := range rules {
		if r.Chain != "forward" || r.Family != "ipv4" || r.Action == "reject" || r.LogMode != "off" || r.LogRequired || r.Schedule != nil || r.Limits != nil || r.L7 != nil || r.Inspection != nil || r.HTTPS != nil || r.Gateway != "" || r.AccessGroup != "" || r.FastPath {
			return Plan{}, fmt.Errorf("%s: нужно обычное правило транзита IPv4 без NFLOG, расписаний и дополнительной обработки", r.ID)
		}
		src, dst := r.Source, r.Destination
		if src == "" {
			src = any4
		}
		if dst == "" {
			dst = any4
		}
		action := "deny"
		if r.Action == "accept" {
			action = "permit"
			if fw.Stateful {
				action += "+reflect"
			}
		}
		ace := action + " src " + src + " dst " + dst
		if r.Protocol != "any" {
			proto := map[string]string{"icmp": "1", "tcp": "6", "udp": "17", "ospf": "89", "vrrp": "112"}[r.Protocol]
			if proto == "" {
				return Plan{}, fmt.Errorf("протокол %s", r.ID)
			}
			ace += " proto " + proto
		}
		if r.DestinationPort > 0 {
			ace += fmt.Sprintf(" dport %d", r.DestinationPort)
		}
		matched := false
		for i := range lists {
			if r.SourceZone != "" && !side(r.SourceZone, i) || r.DestinationZone != "" && !side(r.DestinationZone, 1-i) {
				continue
			}
			if nat && i == 1 && r.Action == "accept" {
				return Plan{}, fmt.Errorf("%s: при исходящем NAT укажите входную зону fast0", r.ID)
			}
			lists[i] = append(lists[i], ace)
			matched = true
		}
		if !matched {
			return Plan{}, fmt.Errorf("%s: зоны должны соответствовать fast0 и fast1", r.ID)
		}
	}
	for i, ls := range lists {
		line := "set acl-plugin acl " + strings.Join(append(ls, deny), ", ")
		if len(line) > 8192 {
			return Plan{}, fmt.Errorf("ACL fast%d превышает 8192 байта, используйте Linux", i)
		}
		p.Commands = append(p.Commands, line, fmt.Sprintf("set acl-plugin interface %s %s acl %d", p.Ports[0], []string{"input", "output"}[i], i))
	}
	outsideACL := "set acl-plugin acl " + strings.Join(append(guard, deny), ", ")
	if len(outsideACL) > 8192 {
		return Plan{}, fmt.Errorf("список внутренних сетей превышает размер ACL VPP")
	}
	p.Commands = append(p.Commands, outsideACL, "set acl-plugin interface "+p.Ports[1]+" input acl 2")
	if c.Mirror {
		p.Commands = append(p.Commands, "create host-interface name fastmon", "set interface state host-fastmon up", "set interface span "+p.Ports[0]+" destination host-fastmon both")
	}
	for _, port := range p.Ports {
		p.Commands = append(p.Commands, "set interface state "+port+" up")
	}
	return p, nil
}

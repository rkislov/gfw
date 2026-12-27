// Package routing turns typed settings into an integrated FRRouting configuration.
// No user-supplied CLI commands or shell fragments are accepted.
package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Config struct {
	Enabled      bool             `json:"enabled"`
	MasterOnly   bool             `json:"master_only,omitempty"`
	RouterID     string           `json:"router_id"`
	ASN          uint32           `json:"asn,omitempty"`
	Paths        int              `json:"paths,omitempty"`
	NET          string           `json:"net,omitempty"`
	Networks     []string         `json:"networks,omitempty"`
	Groups       []Group          `json:"groups,omitempty"`
	Peers        []Peer           `json:"peers,omitempty"`
	Links        []Link           `json:"links,omitempty"`
	BFD          []Session        `json:"bfd,omitempty"`
	Prefixes     []Prefix         `json:"prefixes,omitempty"`
	Maps         []Map            `json:"maps,omitempty"`
	Redistribute []Redistribution `json:"redistribute,omitempty"`
}
type Group struct {
	Name string `json:"name"`
	ASN  uint32 `json:"asn"`
}
type Peer struct {
	Address string `json:"address"`
	ASN     uint32 `json:"asn,omitempty"`
	Group   string `json:"group,omitempty"`
	In      string `json:"in,omitempty"`
	Out     string `json:"out,omitempty"`
	BFD     bool   `json:"bfd,omitempty"`
	Max     int    `json:"max,omitempty"`
}
type Link struct {
	Interface string `json:"interface"`
	Protocol  string `json:"protocol"`
	Area      string `json:"area,omitempty"`
	Cost      int    `json:"cost,omitempty"`
	Passive   bool   `json:"passive,omitempty"`
	P2P       bool   `json:"p2p,omitempty"`
	BFD       bool   `json:"bfd,omitempty"`
	Key       string `json:"key,omitempty"`
}
type Session struct {
	Address    string `json:"address"`
	Interface  string `json:"interface"`
	Interval   int    `json:"interval"`
	Multiplier int    `json:"multiplier"`
}
type Prefix struct {
	Name    string `json:"name"`
	Seq     int    `json:"seq"`
	Action  string `json:"action"`
	Network string `json:"network"`
	LE      int    `json:"le,omitempty"`
}
type Map struct {
	Name       string `json:"name"`
	Seq        int    `json:"seq"`
	Action     string `json:"action"`
	Prefix     string `json:"prefix,omitempty"`
	Community  string `json:"community,omitempty"`
	Preference int    `json:"preference,omitempty"`
}
type Redistribution struct {
	Into string `json:"into"`
	From string `json:"from"`
	Map  string `json:"map"`
}
type Plan struct {
	Text    string
	Daemons []string
}

var ident = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
var device = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var netID = regexp.MustCompile(`^[a-fA-F0-9]{2}(\.[a-fA-F0-9]{4}){4,8}\.00$`)

func addr(v string) netip.Addr { a, _ := netip.ParseAddr(v); return a }
func host(v string) bool {
	a := addr(v)
	return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" && a.String() == v
}
func prefix(v string) netip.Prefix {
	p, e := netip.ParsePrefix(v)
	if e != nil || p.Addr().Is4In6() || p.Masked().String() != v {
		return netip.Prefix{}
	}
	return p
}
func community(v string) bool {
	a, b, ok := strings.Cut(v, ":")
	if !ok {
		return false
	}
	for _, n := range []string{a, b} {
		if _, e := strconv.ParseUint(n, 10, 16); e != nil {
			return false
		}
	}
	return true
}
func Compile(c *Config) (Plan, error) {
	var plan Plan
	if c == nil {
		return plan, nil
	}
	fail := func(s string) (Plan, error) { return Plan{}, errors.New("FRR · " + s) }
	if !c.Enabled && c.RouterID == "" && len(c.Peers)+len(c.Groups)+len(c.Networks)+len(c.Links)+len(c.BFD)+len(c.Maps)+len(c.Prefixes)+len(c.Redistribute) == 0 {
		return plan, nil
	}
	if !addr(c.RouterID).Is4() || !host(c.RouterID) || c.Paths < 0 || c.Paths > 64 {
		return fail("проверьте Router ID (IPv4) и число путей ECMP (1–64)")
	}
	if len(c.Peers) > 128 || len(c.Groups) > 64 || len(c.Links) > 256 || len(c.BFD) > 128 || len(c.Networks) > 512 || len(c.Prefixes) > 1024 || len(c.Maps) > 512 || len(c.Redistribute) > 64 {
		return fail("превышен размер конфигурации")
	}
	var b strings.Builder
	line := func(s string, a ...any) { fmt.Fprintf(&b, s+"\n", a...) }
	line("log syslog informational")
	seen := map[string]bool{}
	unique := func(k string) bool {
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	validEntry := func(kind, n, action string, seq int) bool {
		return ident.MatchString(n) && n != "GFW_DENY" && (action == "permit" || action == "deny") && seq >= 1 && seq <= 65535 && unique(fmt.Sprintf("%s:%s:%d", kind, n, seq))
	}
	families := map[string]string{}
	for _, p := range c.Prefixes {
		n := prefix(p.Network)
		if !validEntry("prefix", p.Name, p.Action, p.Seq) || !n.IsValid() || p.LE != 0 && (p.LE <= n.Bits() || p.LE > n.Addr().BitLen()) {
			return fail("проверьте список префиксов, номер строки и длину маски")
		}
		family := "ip"
		if n.Addr().Is6() {
			family = "ipv6"
		}
		if f := families[p.Name]; f != "" && f != family {
			return fail("разделите IPv4 и IPv6 в списках префиксов")
		}
		families[p.Name] = family
		le := ""
		if p.LE > 0 {
			le = fmt.Sprintf(" le %d", p.LE)
		}
		line("%s prefix-list %s seq %d %s %s%s", family, p.Name, p.Seq, p.Action, p.Network, le)
	}
	maps := map[string]bool{}
	for _, m := range c.Maps {
		if !validEntry("map", m.Name, m.Action, m.Seq) || m.Prefix != "" && families[m.Prefix] == "" || m.Community != "" && !community(m.Community) || m.Preference < 0 || m.Preference > 4294967295 {
			return fail("проверьте Route Map, Prefix List, номер и community (ASN:значение)")
		}
		maps[m.Name] = true
		line("route-map %s %s %d", m.Name, m.Action, m.Seq)
		if m.Prefix != "" {
			line(" match %s address prefix-list %s", families[m.Prefix], m.Prefix)
		}
		if m.Community != "" {
			line(" set community %s additive", m.Community)
		}
		if m.Preference > 0 {
			line(" set local-preference %d", m.Preference)
		}
		line("exit")
	}
	if len(c.Peers) > 0 {
		line("route-map GFW_DENY deny 1\nexit")
	}
	active := map[string]bool{"bgp": c.ASN > 0, "bgp6": c.ASN > 0, "bfd": len(c.BFD) > 0}
	if c.ASN == 0 && len(c.Peers)+len(c.Groups)+len(c.Networks) > 0 {
		return fail("задайте локальную AS для BGP")
	}
	if c.NET != "" && !netID.MatchString(c.NET) {
		return fail("некорректный NET для IS-IS")
	}
	if len(c.BFD) > 0 {
		line("bfd")
		for _, s := range c.BFD {
			if !host(s.Address) || !device.MatchString(s.Interface) || s.Interval < 10 || s.Interval > 60000 || s.Multiplier < 2 || s.Multiplier > 255 || !unique("bfd:"+s.Interface+":"+s.Address) {
				return fail("проверьте адрес соседа BFD, интерфейс, интервал и множитель")
			}
			line(" peer %s interface %s\n  transmit-interval %d\n  receive-interval %d\n  detect-multiplier %d\n exit", s.Address, s.Interface, s.Interval, s.Interval, s.Multiplier)
		}
		line("exit")
	}
	for _, l := range c.Links {
		if !device.MatchString(l.Interface) || l.Interface == "lo" || !unique(l.Protocol+":"+l.Interface) || l.Cost < 0 || l.Cost > 65535 || l.Passive && l.BFD {
			return fail("проверьте интерфейс, стоимость и режим BFD")
		}
		active[l.Protocol] = true
		if l.BFD {
			active["bfd"] = true
		}
		if l.Protocol != "ospf" && l.Protocol != "ospf6" && (l.Area != "" || l.Cost != 0 || l.P2P || l.BFD || l.Key != "") {
			return fail("область, стоимость, P2P, BFD и ключ доступны для OSPF")
		}
		switch l.Protocol {
		case "ospf", "ospf6":
			area := l.Area
			if area == "" {
				area = "0.0.0.0"
			}
			if !addr(area).Is4() {
				return fail("укажите область OSPF в формате 0.0.0.0")
			}
			cmd := "ip ospf"
			if l.Protocol == "ospf6" {
				cmd = "ipv6 ospf6"
			}
			line("interface %s\n %s area %s", l.Interface, cmd, area)
			if l.Cost > 0 {
				line(" %s cost %d", cmd, l.Cost)
			}
			if l.P2P {
				line(" %s network point-to-point", cmd)
			}
			if l.BFD {
				line(" %s bfd", cmd)
			}
			if l.Passive && l.Protocol == "ospf6" {
				line(" ipv6 ospf6 passive")
			}
			if l.Key != "" {
				if !ident.MatchString(l.Key) || l.Protocol != "ospf" {
					return fail("укажите имя ключа OSPFv2")
				}
				line(" ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 @%s@", l.Key)
			}
			line("exit")
		case "rip", "ripng":
		case "isis":
			if c.NET == "" {
				return fail("задайте NET для IS-IS")
			}
			line("interface %s\n ip router isis GFW\n ipv6 router isis GFW", l.Interface)
			if l.Passive {
				line(" isis passive")
			}
			line("exit")
		default:
			return fail("неизвестный протокол интерфейса")
		}
	}
	for _, r := range c.Redistribute {
		if !active[r.Into] || !slices.Contains([]string{"bgp", "bgp6", "ospf", "ospf6", "rip", "ripng"}, r.Into) || !maps[r.Map] || !unique("red:"+r.From+":"+r.Into) {
			return fail("укажите активный протокол и Route Map для перераспределения")
		}
		ipv6 := slices.Contains([]string{"bgp6", "ospf6", "ripng"}, r.Into)
		if !slices.Contains([]string{"static", "connected", "bgp", "isis", "ospf", "ospf6", "rip", "ripng"}, r.From) || r.Into == r.From || r.Into == "bgp6" && r.From == "bgp" || ipv6 && (r.From == "ospf" || r.From == "rip") || !ipv6 && (r.From == "ospf6" || r.From == "ripng") {
			return fail("недопустимый источник маршрутов")
		}
	}
	redistribute := func(name string) {
		for _, r := range c.Redistribute {
			if r.Into == name {
				line(" redistribute %s route-map %s", r.From, r.Map)
			}
		}
	}
	for _, name := range []string{"ospf", "ospf6", "rip", "ripng", "isis"} {
		if !active[name] {
			continue
		}
		line("router %s", map[string]string{"isis": "isis GFW", "ospf": "ospf", "ospf6": "ospf6", "rip": "rip", "ripng": "ripng"}[name])
		switch name {
		case "ospf", "ospf6":
			line(" %s router-id %s", name, c.RouterID)
		case "rip":
			line(" version 2")
		case "isis":
			line(" net %s\n is-type level-2-only", c.NET)
		}
		for _, l := range c.Links {
			if l.Protocol == name {
				if name == "rip" || name == "ripng" {
					line(" network %s", l.Interface)
				}
				if l.Passive && name != "ospf6" && name != "isis" {
					line(" passive-interface %s", l.Interface)
				}
			}
		}
		redistribute(name)
		line("exit")
	}
	if c.ASN > 0 {
		line("router bgp %d\n bgp router-id %s\n no bgp default ipv4-unicast\n bgp ebgp-requires-policy", c.ASN, c.RouterID)
		groups := map[string]bool{}
		for _, g := range c.Groups {
			if !ident.MatchString(g.Name) || g.ASN == 0 || groups[g.Name] {
				return fail("проверьте группу соседей BGP и её AS")
			}
			groups[g.Name] = true
			line(" neighbor %s peer-group\n neighbor %s remote-as %d", g.Name, g.Name, g.ASN)
		}
		for _, p := range c.Peers {
			if !host(p.Address) || !unique("peer:"+p.Address) || p.Max < 0 || p.Max > 10000000 || p.In != "" && !maps[p.In] || p.Out != "" && !maps[p.Out] {
				return fail("проверьте адрес, лимит и политики соседа BGP")
			}
			if p.Group != "" {
				if !groups[p.Group] || p.ASN != 0 {
					return fail("укажите группу соседей или AS")
				}
				line(" neighbor %s peer-group %s", p.Address, p.Group)
			} else {
				if p.ASN == 0 {
					return fail("задайте AS соседа")
				}
				line(" neighbor %s remote-as %d", p.Address, p.ASN)
			}
			if p.BFD {
				active["bfd"] = true
				line(" neighbor %s bfd", p.Address)
			}
		}
		for _, v6 := range []bool{false, true} {
			af, proto := "ipv4", "bgp"
			if v6 {
				af, proto = "ipv6", "bgp6"
			}
			line(" address-family %s unicast", af)
			for _, n := range c.Networks {
				p := prefix(n)
				if !p.IsValid() {
					return fail("проверьте анонсы BGP")
				}
				if p.Addr().Is6() == v6 {
					if !unique("net:" + n) {
						return fail("повтор анонса")
					}
					line("  network %s", n)
				}
			}
			for _, p := range c.Peers {
				if addr(p.Address).Is6() == v6 {
					line("  neighbor %s activate", p.Address)
					for i, m := range []string{p.In, p.Out} {
						if m == "" {
							m = "GFW_DENY"
						}
						line("  neighbor %s route-map %s %s", p.Address, m, []string{"in", "out"}[i])
					}
					if p.Max > 0 {
						line("  neighbor %s maximum-prefix %d", p.Address, p.Max)
					}
				}
			}
			if c.Paths > 0 {
				line("  maximum-paths %d\n  maximum-paths ibgp %d", c.Paths, c.Paths)
			}
			redistribute(proto)
			line(" exit-address-family")
		}
		line("exit")
	}
	for _, p := range []string{"bgp", "ospf", "ospf6", "rip", "ripng", "isis", "bfd"} {
		if active[p] {
			plan.Daemons = append(plan.Daemons, p+"d")
		}
	}
	if c.Enabled && len(plan.Daemons) == 0 {
		return fail("настройте хотя бы один протокол")
	}
	plan.Text = b.String()
	return plan, nil
}

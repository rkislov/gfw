// Package netconfig describes the static, explicitly owned part of the network.
package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var Name = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)
var qosIdentifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type Link struct {
	VirtualIPs []string `json:"virtual_ips,omitempty"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Parent     string   `json:"parent"`
	VLAN       int      `json:"vlan"`
	Members    []string `json:"members"`
	BondMode   string   `json:"bond_mode"`
	MTU        int      `json:"mtu"`
	Up         bool     `json:"up"`
	Addresses  []string `json:"addresses"`
	Adopt      bool     `json:"adopt"`
}
type Route struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
}
type MultiWAN struct {
	Groups          []GatewayGroup `json:"groups,omitempty"`
	Policies        []WANPolicy    `json:"policies,omitempty"`
	Enabled         bool           `json:"enabled"`
	Mode            string         `json:"mode"`
	IntervalSeconds int            `json:"interval_seconds"`
	TimeoutMillis   int            `json:"timeout_millis"`
	FailureCount    int            `json:"failure_count"`
	RecoveryCount   int            `json:"recovery_count"`
	WANs            []WAN          `json:"wans"`
}
type WAN struct {
	Name       string   `json:"name,omitempty"`
	MaxLatency int      `json:"max_latency_ms,omitempty"`
	MaxLoss    int      `json:"max_loss,omitempty"`
	Interface  string   `json:"interface"`
	Gateway    string   `json:"gateway"`
	Metric     int      `json:"metric"`
	Weight     int      `json:"weight"`
	Targets    []string `json:"targets"`
}
type QoSConfig struct {
	Interfaces []QoSInterface `json:"interfaces"`
}
type QoSInterface struct {
	Name    string     `json:"name"`
	Rate    uint64     `json:"rate_bps"`
	Classes []QoSClass `json:"classes"`
}
type QoSClass struct {
	L7Tag           uint16 `json:"l7_tag,omitempty"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	Source          string `json:"source,omitempty"`
	Destination     string `json:"destination,omitempty"`
	Protocol        string `json:"protocol"`
	DestinationPort int    `json:"destination_port,omitempty"`
	MinRate         uint64 `json:"min_rate_bps"`
	MaxRate         uint64 `json:"max_rate_bps"`
	Priority        int    `json:"priority"`
}
type Config struct {
	Advanced
	Interfaces []Link     `json:"interfaces"`
	Routes     []Route    `json:"routes"`
	MultiWAN   *MultiWAN  `json:"multi_wan,omitempty"`
	QoS        *QoSConfig `json:"qos,omitempty"`
}

func Empty() Config { return Config{Interfaces: []Link{}, Routes: []Route{}} }

func Canonical(c Config) Config {
	c.Advanced = c.Advanced.clone()
	if c.Interfaces != nil {
		c.Interfaces = append([]Link{}, c.Interfaces...)
	}
	if c.Routes != nil {
		c.Routes = append([]Route{}, c.Routes...)
	}
	if c.MultiWAN != nil {
		copy := *c.MultiWAN
		copy.Groups = append([]GatewayGroup(nil), copy.Groups...)
		for i, g := range copy.Groups {
			if g.SDWAN != nil {
				v := *g.SDWAN
				copy.Groups[i].SDWAN = &v
			}
			copy.Groups[i].Members = append([]GatewayMember(nil), g.Members...)
		}
		copy.Policies = append([]WANPolicy(nil), copy.Policies...)
		copy.WANs = append([]WAN{}, c.MultiWAN.WANs...)
		for i := range copy.WANs {
			copy.WANs[i].Targets = append([]string{}, copy.WANs[i].Targets...)
		}
		c.MultiWAN = &copy
	}
	if c.QoS != nil {
		copy := *c.QoS
		copy.Interfaces = append([]QoSInterface{}, c.QoS.Interfaces...)
		for i := range copy.Interfaces {
			copy.Interfaces[i].Classes = append([]QoSClass{}, copy.Interfaces[i].Classes...)
		}
		c.QoS = &copy
	}
	for i := range c.Interfaces {
		l := &c.Interfaces[i]
		l.VirtualIPs = append([]string(nil), l.VirtualIPs...)
		for j, a := range l.VirtualIPs {
			if p, err := netip.ParsePrefix(a); err == nil {
				l.VirtualIPs[j] = p.String()
			}
		}
		l.Members = append([]string{}, l.Members...)
		l.Addresses = append([]string{}, l.Addresses...)
		for j, a := range l.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				l.Addresses[j] = p.String()
			}
		}
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		if p, err := netip.ParsePrefix(r.Destination); err == nil {
			r.Destination = p.String()
		}
		if a, err := netip.ParseAddr(r.Gateway); err == nil {
			r.Gateway = a.String()
		}
	}
	if c.MultiWAN != nil {
		for i := range c.MultiWAN.WANs {
			w := &c.MultiWAN.WANs[i]
			if a, err := netip.ParseAddr(w.Gateway); err == nil {
				w.Gateway = a.String()
			}
			for j, target := range w.Targets {
				host, port, err := net.SplitHostPort(target)
				if err == nil {
					if a, e := netip.ParseAddr(host); e == nil {
						w.Targets[j] = net.JoinHostPort(a.String(), port)
					}
				}
			}
		}
	}
	return c
}
func (c Config) Map() map[string]Link {
	out := map[string]Link{}
	for _, l := range c.Interfaces {
		out[l.Name] = l
	}
	return out
}
func Validate(c Config) error {
	c = Canonical(c)
	if c.Interfaces == nil || c.Routes == nil {
		return errors.New("interfaces и routes должны быть массивами")
	}
	if len(c.Interfaces) > 128 || len(c.Routes) > 1024 {
		return errors.New("не более 128 интерфейсов и 1024 маршрутов")
	}
	links := c.Map()
	if len(links) != len(c.Interfaces) {
		return errors.New("имена интерфейсов повторяются")
	}
	members := map[string]string{}
	vlans := map[string]bool{}
	ips := map[netip.Addr]string{}
	for _, l := range c.Interfaces {
		if !Name.MatchString(l.Name) || l.Name == "lo" || l.Name == "default" {
			return fmt.Errorf("недопустимое имя интерфейса %q", l.Name)
		}
		if l.Type != "physical" && l.Type != "vlan" && l.Type != "bridge" && l.Type != "bond" {
			return fmt.Errorf("%s: неизвестный тип", l.Name)
		}
		if l.MTU < 576 || l.MTU > 9216 {
			return fmt.Errorf("%s: MTU должен быть 576–9216", l.Name)
		}
		if len(l.Addresses) > 32 || len(l.Members) > 32 {
			return errors.New("слишком много адресов или портов")
		}
		if l.Type == "vlan" {
			if !Name.MatchString(l.Parent) || l.Parent == l.Name || l.VLAN < 1 || l.VLAN > 4094 {
				return fmt.Errorf("%s: нужны родитель и VLAN ID 1–4094", l.Name)
			}
			key := fmt.Sprintf("%s/%d", l.Parent, l.VLAN)
			if vlans[key] {
				return errors.New("повтор VLAN ID на одном родителе")
			}
			vlans[key] = true
			if p, ok := links[l.Parent]; ok && l.MTU > p.MTU {
				return errors.New("MTU VLAN больше родительского")
			}
		} else if l.Parent != "" || l.VLAN != 0 {
			return errors.New("родитель и VLAN ID допустимы только для VLAN")
		}
		if l.Type == "bond" {
			if l.BondMode != "active-backup" && l.BondMode != "802.3ad" {
				return errors.New("bond: допустимы active-backup и 802.3ad")
			}
			if len(l.Members) < 2 {
				return errors.New("bond требует минимум два порта")
			}
		} else if l.BondMode != "" {
			return errors.New("режим агрегации допустим только для bond")
		}
		if l.Type != "bridge" && l.Type != "bond" && len(l.Members) != 0 {
			return errors.New("порты допустимы только для bridge/bond")
		}
		for _, n := range l.Members {
			p, ok := links[n]
			if !ok || n == l.Name {
				return fmt.Errorf("%s: порт %s должен быть отдельным управляемым интерфейсом", l.Name, n)
			}
			if members[n] != "" {
				return fmt.Errorf("%s уже включён в %s", n, members[n])
			}
			members[n] = l.Name
			if (l.Up && !p.Up) || len(p.Addresses) > 0 || p.MTU != l.MTU {
				return fmt.Errorf("%s: порт должен быть включён, без IP, с MTU как у %s", n, l.Name)
			}
			if l.Type == "bond" && p.Type != "physical" {
				return errors.New("портами bond могут быть только физические интерфейсы")
			}
		}
		for _, a := range l.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() || p.Addr().Is4In6() {
				return fmt.Errorf("%s: недопустимый статический IP/CIDR %q", l.Name, a)
			}
			if p.Addr().Is6() && l.MTU < 1280 {
				return errors.New("IPv6 требует MTU не меньше 1280")
			}
			if previous := ips[p.Addr()]; previous != "" {
				return fmt.Errorf("IP %s повторяется на %s и %s", p.Addr(), previous, l.Name)
			}
			ips[p.Addr()] = l.Name
		}
	}
	if err := c.validateAdvanced(members); err != nil {
		return err
	}
	if _, err := Order(c.Interfaces); err != nil {
		return err
	}
	for i, a := range c.Interfaces {
		for _, b := range c.Interfaces[i+1:] {
			for _, x := range a.Addresses {
				p, _ := netip.ParsePrefix(x)
				for _, y := range b.Addresses {
					q, _ := netip.ParsePrefix(y)
					if p.Overlaps(q) {
						return fmt.Errorf("подсети %s и %s пересекаются", a.Name, b.Name)
					}
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range c.Routes {
		l, ok := links[r.Interface]
		if !ok || !l.Up || members[r.Interface] != "" {
			return errors.New("маршрут должен ссылаться на включённый интерфейс с IP, не порт моста/bond")
		}
		p, err := netip.ParsePrefix(r.Destination)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errors.New("назначение маршрута должно быть адресом сети IP/CIDR")
		}
		if r.Metric < 1 || r.Metric > 65535 {
			return errors.New("метрика должна быть 1–65535")
		}
		if r.Gateway != "" {
			g, err := netip.ParseAddr(r.Gateway)
			if err != nil || g.Is4() != p.Addr().Is4() || g.IsUnspecified() || g.IsMulticast() || g.IsLoopback() {
				return errors.New("недопустимый шлюз или семейство IP")
			}
			// IPv6 link-local gateways are tied to the explicitly selected
			// interface; they need not belong to its global address prefix.
			reachable := g.Is6() && g.IsLinkLocalUnicast()
			for _, a := range l.Addresses {
				ap, _ := netip.ParsePrefix(a)
				if ap.Contains(g) && ap.Addr() != g {
					reachable = true
				}
			}
			if !reachable {
				return errors.New("шлюз должен находиться в подключённой подсети интерфейса")
			}
		}
		key := fmt.Sprintf("%s/%d/%s/%s", r.Destination, r.Metric, r.Interface, r.Gateway)
		if seen[key] {
			return errors.New("повтор назначения и метрики маршрута")
		}
		seen[key] = true
	}
	if c.MultiWAN != nil {
		m := c.MultiWAN
		if err := m.validatePolicy(); err != nil {
			return err
		}
		if m.Enabled {
			if m.Mode != "failover" && m.Mode != "balance" || len(m.WANs) < 1 || len(m.WANs) > 8 || m.IntervalSeconds < 5 || m.IntervalSeconds > 300 || m.TimeoutMillis < 100 || m.TimeoutMillis > 5000 || m.FailureCount < 1 || m.FailureCount > 10 || m.RecoveryCount < 1 || m.RecoveryCount > 10 {
				return errors.New("Multi-WAN: проверьте режим, 1–8 каналов, интервал и пороги проверок")
			}
			wanKeys, routeKeys := map[string]bool{}, map[string]bool{}
			families := map[bool]int{}
			priorities := map[bool]map[int]bool{true: {}, false: {}}
			for _, w := range m.WANs {
				link, ok := links[w.Interface]
				g, err := netip.ParseAddr(w.Gateway)
				dynamic := w.Gateway == "auto"
				if dynamic {
					if c.Uplink == nil || !(c.DHCP(w.Interface) || c.Uplink.Mode == "pppoe" && w.Interface == PPPName) || w.Metric != c.Uplink.Metric {
						return errors.New("Для auto выберите интерфейс DHCP или gfwppp0 и метрику WAN")
					}
				} else if !ok || !link.Up || err != nil || !g.IsGlobalUnicast() && !g.IsLinkLocalUnicast() || g.Is4In6() || g.Zone() != "" {
					return errors.New("Multi-WAN: проверьте интерфейс и шлюз")
				}
				ipv4 := w.Family() == 4
				if w.Metric < 1 || w.Metric > 65535 || w.Weight < 1 || w.Weight > 256 || len(w.Targets) < 1 || len(w.Targets) > 8 {
					return errors.New("Multi-WAN: укажите включённый интерфейс, IP-шлюз, метрику, вес и 1–8 проверок")
				}
				if !dynamic {
					key := w.Interface + "/" + g.String()
					if wanKeys[key] {
						return errors.New("Multi-WAN: шлюз на интерфейсе повторяется")
					}
					wanKeys[key] = true
					reachable := g.Is6() && g.IsLinkLocalUnicast()
					for _, a := range link.Addresses {
						p, _ := netip.ParsePrefix(a)
						if p.Addr().Is4() == g.Is4() && p.Contains(g) && p.Addr() != g {
							reachable = true
						}
					}
					if !reachable {
						return fmt.Errorf("Multi-WAN: шлюз %s должен находиться в подключённой подсети %s", g, w.Interface)
					}
					routeKey := ""
					for _, r := range c.Routes {
						p, _ := netip.ParsePrefix(r.Destination)
						if p.IsValid() && p.Bits() == 0 && r.Interface == w.Interface && r.Gateway == g.String() && r.Metric == w.Metric {
							routeKey = fmt.Sprintf("%t/%s/%s/%d", g.Is4(), r.Interface, g, r.Metric)
							break
						}
					}
					if routeKey == "" || routeKeys[routeKey] {
						return errors.New("Multi-WAN: для каждого канала нужен отдельный default route с тем же шлюзом и метрикой")
					}
					routeKeys[routeKey] = true
				}
				if m.Mode == "failover" && priorities[ipv4][w.Metric] {
					return errors.New("Multi-WAN: метрики каналов одного семейства должны различаться")
				}
				priorities[ipv4][w.Metric] = true
				families[ipv4]++
				for _, target := range w.Targets {
					host, port, err := net.SplitHostPort(target)
					ip, ipErr := netip.ParseAddr(host)
					_, portErr := strconv.Atoi(port)
					portNumber, _ := strconv.Atoi(port)
					if err != nil || ipErr != nil || portErr != nil || portNumber < 1 || portNumber > 65535 || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" || ips[ip] != "" || ip.Is4() != ipv4 {
						return fmt.Errorf("Multi-WAN: проверка %q должна быть числовым IP:порт того же семейства", target)
					}
				}
			}
			if m.Mode == "balance" && (families[true] == 1 || families[false] == 1) {
				return errors.New("Multi-WAN: балансировка требует минимум два канала в каждом семействе IP")
			}
			for _, r := range c.Routes {
				p, _ := netip.ParsePrefix(r.Destination)
				if p.IsValid() && p.Bits() == 0 {
					key := fmt.Sprintf("%t/%s/%s/%d", p.Addr().Is4(), r.Interface, r.Gateway, r.Metric)
					if !routeKeys[key] {
						return errors.New("Multi-WAN: все default routes должны быть привязаны к каналам")
					}
				}
			}
		}
	}
	if c.QoS != nil {
		if c.QoS.Interfaces == nil {
			return errors.New("QoS: interfaces должен быть JSON-массивом")
		}
		if len(c.QoS.Interfaces) > 32 {
			return errors.New("QoS: не более 32 интерфейсов")
		}
		usedIfaces := map[string]bool{}
		for _, qi := range c.QoS.Interfaces {
			if qi.Classes == nil {
				return errors.New("QoS: classes должен быть JSON-массивом")
			}
			link, ok := links[qi.Name]
			if !ok || !link.Up || members[qi.Name] != "" || usedIfaces[qi.Name] || qi.Rate < 10000 || qi.Rate > 100_000_000_000 || len(qi.Classes) > 64 {
				return errors.New("QoS: проверьте включённый интерфейс, скорость и количество классов")
			}
			usedIfaces[qi.Name] = true
			tags := map[uint16]bool{}
			classIDs := map[uint16]string{}
			var minimum uint64
			for _, cl := range qi.Classes {
				if !qosIdentifier.MatchString(cl.ID) || cl.Name == "" || len(cl.Name) > 100 || cl.Priority < 1 || cl.Priority > 7 || cl.MinRate == 0 || cl.MinRate > cl.MaxRate || cl.MaxRate > qi.Rate || cl.DestinationPort < 0 || cl.DestinationPort > 65535 {
					return fmt.Errorf("QoS %s: проверьте имя, приоритет и скорости класса", qi.Name)
				}
				minimum += cl.MinRate
				if minimum > qi.Rate {
					return fmt.Errorf("QoS %s: гарантированная скорость классов превышает скорость интерфейса", qi.Name)
				}
				if cl.Protocol != "any" && cl.Protocol != "tcp" && cl.Protocol != "udp" {
					return fmt.Errorf("QoS %s: протокол должен быть any, tcp или udp", qi.Name)
				}
				if cl.DestinationPort != 0 && cl.Protocol != "tcp" && cl.Protocol != "udp" {
					return fmt.Errorf("QoS %s: порт допустим только для TCP/UDP", qi.Name)
				}
				family := -1
				for _, raw := range []string{cl.Source, cl.Destination} {
					if raw == "" {
						continue
					}
					p, e := netip.ParsePrefix(raw)
					if e != nil || p != p.Masked() || p.Addr().Is4In6() {
						return fmt.Errorf("QoS %s: адрес должен быть каноническим IP/CIDR", qi.Name)
					}
					f := 0
					if p.Addr().Is6() {
						f = 1
					}
					if family >= 0 && family != f {
						return fmt.Errorf("QoS %s: адреса класса должны быть одного семейства", qi.Name)
					}
					family = f
				}
				if cl.L7Tag != 0 {
					if tags[cl.L7Tag] || cl.Source != "" || cl.Destination != "" || cl.Protocol != "any" || cl.DestinationPort != 0 {
						return errors.New("QoS: для nDPI выберите уникальную метку и оставьте фильтры адресов и протокола пустыми")
					}
					tags[cl.L7Tag] = true
				} else if cl.Source == "" && cl.Destination == "" && cl.Protocol == "any" {
					return fmt.Errorf("QoS %s: класс должен содержать хотя бы одно условие", qi.Name)
				}
				minor := qosClassID(qi.Name, cl.ID)
				if previous := classIDs[minor]; previous != "" {
					return fmt.Errorf("QoS: ID классов %s и %s конфликтуют", previous, cl.ID)
				}
				classIDs[minor] = cl.ID
			}
		}
	}
	return nil
}
func Order(links []Link) ([]Link, error) {
	index := map[string]Link{}
	for _, l := range links {
		index[l.Name] = l
	}
	visiting := map[string]bool{}
	done := map[string]bool{}
	out := []Link{}
	var walk func(string) error
	walk = func(name string) error {
		l, ok := index[name]
		if !ok || done[name] {
			return nil
		}
		if visiting[name] {
			return errors.New("циклическая зависимость интерфейсов")
		}
		visiting[name] = true
		deps := append([]string{}, l.Members...)
		if l.Parent != "" {
			deps = append(deps, l.Parent)
		}
		for _, d := range deps {
			if err := walk(d); err != nil {
				return err
			}
		}
		visiting[name] = false
		done[name] = true
		out = append(out, l)
		return nil
	}
	names := []string{}
	for n := range index {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := walk(n); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Render emits only typed values: no shell fragments, hooks or arbitrary options.
func Render(c Config) map[string]map[string]string {
	c = Canonical(c)
	out := map[string]map[string]string{}
	for _, l := range c.Interfaces {
		typ := map[string]string{"physical": "eth", "vlan": "vlan", "bridge": "bri", "bond": "bond"}[l.Type]
		on := "yes"
		if !l.Up {
			on = "no"
		}
		options := fmt.Sprintf("# Managed by GFW\nTYPE=%s\nBOOTPROTO=static\nONBOOT=%s\nDISABLED=no\nNM_CONTROLLED=no\nUSE_IFPLUGD=no\nUSE_HOTPLUG=no\nCONFIG_WIRELESS=no\nCONFIG_IPV4=yes\nCONFIG_IPV6=yes\nMTU=%d\n", typ, on, l.MTU)
		if l.Type == "vlan" {
			options += fmt.Sprintf("HOST='%s'\nVID=%d\n", l.Parent, l.VLAN)
		}
		if l.Type == "bridge" {
			options += fmt.Sprintf("HOST='%s'\nBRIDGE_OPTIONS='stp_state 0'\n", strings.Join(l.Members, " "))
		}
		if l.Type == "bond" {
			mode := 1
			if l.BondMode == "802.3ad" {
				mode = 4
			}
			options += fmt.Sprintf("HOST='%s'\nBONDMODE=%d\nBONDOPTIONS='miimon=100'\n", strings.Join(l.Members, " "), mode)
		}
		files := map[string]string{"options": options, "ipv4address": "", "ipv6address": "", "ipv4route": "", "ipv6route": "", "sysctl.conf": "accept_ra=0\nautoconf=0\n", ".gfw-owned": "gfw-network-v1\n"}
		for _, a := range l.Addresses {
			p, _ := netip.ParsePrefix(a)
			key := "ipv4address"
			if p.Addr().Is6() {
				key = "ipv6address"
			}
			files[key] += a + "\n"
		}
		for _, r := range c.Routes {
			if r.Interface != l.Name {
				continue
			}
			p, _ := netip.ParsePrefix(r.Destination)
			key := "ipv4route"
			if p.Addr().Is6() {
				key = "ipv6route"
			}
			line := r.Destination
			if r.Gateway != "" {
				line += " via " + r.Gateway
			}
			files[key] += fmt.Sprintf("%s dev %s metric %d proto 245\n", line, r.Interface, r.Metric)
		}
		out[l.Name] = files
	}
	return out
}

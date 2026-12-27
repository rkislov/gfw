package netconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/rkislov/gfw/internal/routing"
)

// These settings travel with the network revision. PPP credentials stay in
// pppd's root-owned secrets files and are never included in the HTTP model.
type Advanced struct {
	FRR    *routing.Config `json:"frr,omitempty"`
	VRRP   *VRRP           `json:"vrrp,omitempty"`
	Uplink *Uplink         `json:"uplink,omitempty"`
	Relay  *Relay          `json:"relay,omitempty"`
	NTP    *Clock          `json:"ntp,omitempty"`
	RA     []Advertisement `json:"ra,omitempty"`
	ARP    []Neighbor      `json:"arp,omitempty"`
	Cards  []Card          `json:"cards,omitempty"`
}
type Uplink struct {
	Interface string `json:"interface"`
	Mode      string `json:"mode"`
	User      string `json:"user,omitempty"`
	Metric    int    `json:"metric"`
}
type Relay struct {
	Interface string `json:"interface"`
	Upstream  string `json:"upstream"`
	Server    string `json:"server"`
}
type Clock struct {
	Servers []string `json:"servers"`
	Allow   string   `json:"allow,omitempty"` // existing single-prefix profiles
	Subnets []string `json:"subnets,omitempty"`
}

func (n Clock) clients() []string {
	if n.Allow != "" {
		return []string{n.Allow}
	}
	return n.Subnets
}

type Advertisement struct {
	Interface string `json:"interface"`
	Prefix    string `json:"prefix"`
}
type Neighbor struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
}
type Card struct {
	Interface string `json:"interface"`
	GRO       bool   `json:"gro"`
	GSO       bool   `json:"gso"`
	TSO       bool   `json:"tso"`
}

const PPPName = "gfwppp0"

func (c Config) DHCP(name string) bool {
	return c.Uplink != nil && c.Uplink.Mode == "dhcp" && c.Uplink.Interface == name
}
func (c Config) Extended() bool {
	if c.FRR != nil || c.VRRP != nil || c.Uplink != nil || c.Relay != nil || c.NTP != nil || len(c.RA)+len(c.ARP)+len(c.Cards) > 0 {
		return true
	}
	for _, l := range c.Interfaces {
		if len(l.VirtualIPs) > 0 {
			return true
		}
	}
	return false
}
func (a Advanced) clone() Advanced {
	if a.FRR != nil {
		data, _ := json.Marshal(a.FRR)
		a.FRR = new(routing.Config)
		_ = json.Unmarshal(data, a.FRR)
	}

	if a.VRRP != nil {
		v := *a.VRRP
		a.VRRP = &v
	}
	if a.Uplink != nil {
		v := *a.Uplink
		a.Uplink = &v
	}
	if a.Relay != nil {
		v := *a.Relay
		a.Relay = &v
	}
	if a.NTP != nil {
		v := *a.NTP
		v.Servers = slices.Clone(v.Servers)
		v.Subnets = slices.Clone(v.Subnets)
		a.NTP = &v
	}
	a.RA = slices.Clone(a.RA)
	a.ARP = slices.Clone(a.ARP)
	a.Cards = slices.Clone(a.Cards)
	return a
}

var pppLogin = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@+-]{0,126}$`)
var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validServer(s string) bool {
	if ip, e := netip.ParseAddr(s); e == nil {
		return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
	}
	if len(s) > 253 {
		return false
	}
	for _, v := range strings.Split(s, ".") {
		if !dnsLabel.MatchString(v) {
			return false
		}
	}
	return true
}
func validIP4(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.Is4() && a.IsGlobalUnicast()
}
func (c Config) validateAdvanced(members map[string]string) error {
	if _, err := routing.Compile(c.FRR); err != nil {
		return err
	}
	if c.FRR != nil && c.FRR.Enabled && c.FRR.MasterOnly && c.VRRP == nil {
		return errors.New("FRR: для режима активного узла нужен VRRP")
	}

	links := c.Map()
	valid := func(name string) bool {
		return Name.MatchString(name) && name != "lo" && name != "default" && name != "all" && members[name] == ""
	}
	if v := c.VRRP; v != nil {
		if err := v.validate(); err != nil {
			return err
		}
		if !valid(v.Interface) {
			return errors.New("недопустимый интерфейс VRRP")
		}
		if _, ok := links[v.Interface]; ok {
			if err := v.checkLinks(links); err != nil {
				return err
			}
		}
	}
	for _, l := range c.Interfaces {
		seen := map[string]bool{}
		for _, v := range l.VirtualIPs {
			if seen[v] || !l.Up || !slices.Contains(l.Addresses, v) || len(l.VirtualIPs) >= len(l.Addresses) {
				return fmt.Errorf("%s: виртуальные IP требуют основного адреса и уникальных IP/CIDR в списке адресов", l.Name)
			}
			seen[v] = true
		}
	}
	if u := c.Uplink; u != nil {
		l := links[u.Interface]
		if !valid(u.Interface) || !l.Up || len(l.Addresses) != 0 || (l.Type != "physical" && l.Type != "vlan") || u.Metric < 1 || u.Metric > 65535 {
			return errors.New("WAN: выберите включённый Ethernet или VLAN без статических адресов и метрику 1–65535")
		}
		if c.MultiWAN != nil && c.MultiWAN.Enabled {
			found := false
			for _, wan := range c.MultiWAN.WANs {
				if wan.Gateway == "auto" {
					found = true
				}
			}
			if !found {
				return errors.New("Добавьте динамический шлюз auto в Multi-WAN")
			}
		}
		for _, r := range c.Routes {
			if r.Interface == l.Name || r.Destination == "0.0.0.0/0" && (c.MultiWAN == nil || !c.MultiWAN.Enabled) {
				return errors.New("WAN: удалите конфликтующие статические маршруты и шлюз IPv4 по умолчанию")
			}
		}
		switch u.Mode {
		case "dhcp":
			if u.User != "" {
				return errors.New("DHCP не использует логин")
			}
		case "pppoe":
			if !pppLogin.MatchString(u.User) || l.MTU < 1500 || links[PPPName].Name != "" {
				return errors.New("PPPoE: проверьте логин, MTU от 1500 и свободное имя gfwppp0")
			}
		default:
			return errors.New("WAN: выберите DHCP или PPPoE")
		}
	}
	if len(c.ARP) > 256 || len(c.RA) > 32 || len(c.Cards) > 32 {
		return errors.New("допустимо до 256 соседей, 32 сетевых карт и 32 профилей RA")
	}
	if r := c.Relay; r != nil {
		if !valid(r.Interface) || !valid(r.Upstream) || r.Interface == r.Upstream || !validIP4(r.Server) {
			return errors.New("DHCP Relay: нужны разные клиентский и серверный интерфейсы и IPv4 сервера")
		}
	}
	if n := c.NTP; n != nil {
		if len(n.Servers) < 1 || len(n.Servers) > 8 {
			return errors.New("NTP: задайте от 1 до 8 серверов")
		}
		seen := map[string]bool{}
		for _, s := range n.Servers {
			if !validServer(s) || seen[strings.ToLower(s)] {
				return errors.New("NTP: укажите уникальные имена или IP серверов")
			}
			seen[strings.ToLower(s)] = true
		}
		if n.Allow != "" && len(n.Subnets) > 0 {
			return errors.New("NTP: используйте один формат списка подсетей")
		}
		if len(n.Subnets) > 256 {
			return errors.New("NTP: допустимо до 256 подсетей")
		}
		prefixes := map[netip.Prefix]bool{}
		for _, cidr := range n.clients() {
			p, e := netip.ParsePrefix(cidr)
			if prefixes[p] {
				return errors.New("NTP: подсеть уже добавлена")
			}
			prefixes[p] = true
			if e != nil || p != p.Masked() || !privatePrefix(p) {
				return errors.New("NTP: разрешена только внутренняя подсеть с маской")
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range c.RA {
		p, e := netip.ParsePrefix(r.Prefix)
		if !valid(r.Interface) || e != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Bits() != 64 || p != p.Masked() || seen[r.Interface] || seen[p.String()] {
			return errors.New("IPv6 RA: нужен уникальный интерфейс и уникальная сеть IPv6 /64 без битов хоста")
		}
		seen[p.String()] = true
		seen[r.Interface] = true
	}
	for _, a := range c.ARP {
		mac, e := net.ParseMAC(a.MAC)
		if !valid(a.Interface) || !validIP4(a.IP) || seen[a.Interface+"/"+a.IP] || e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			return errors.New("ARP: проверьте интерфейс, уникальность IPv4 и индивидуальный MAC")
		}
		seen[a.Interface+"/"+a.IP] = true
	}
	for _, n := range c.Cards {
		if !valid(n.Interface) || seen["card/"+n.Interface] {
			return errors.New("укажите сетевую карту один раз")
		}
		seen["card/"+n.Interface] = true
	}
	return nil
}
func privatePrefix(p netip.Prefix) bool {
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		q := netip.MustParsePrefix(s)
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

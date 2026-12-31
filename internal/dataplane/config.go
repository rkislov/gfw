package dataplane

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

const Dir = "/run/gfw-fast"
const Socket = Dir + "/cli.sock"
const Namespace = "gfw-fast"

// fast0 is inside, fast1 is outside. Only links in our dedicated namespace
// can be attached. We never move a host port or replace its XDP program.
type Config struct {
	Inline  *InlineHardware `json:"inline,omitempty"`
	Engine  string          `json:"engine"`
	CPU     int             `json:"cpu"`
	Inside  string          `json:"inside"`
	Outside string          `json:"outside"`
	Routes  []Route         `json:"routes,omitempty"`
	PCI     []string        `json:"pci,omitempty"`
	Mirror  bool            `json:"mirror,omitempty"`
	HA      bool            `json:"ha,omitempty"`
	Policy  policy.Config   `json:"policy"`
}
type Route struct {
	Prefix string `json:"prefix"`
	Via    string `json:"via"`
}
type RXAssignment struct {
	WANQueues []int `json:"wan_queues,omitempty"`
	Worker    int   `json:"worker"`
	CPU       int   `json:"cpu"`
	Queues    []int `json:"queues"`
}
type Plan struct {
	l7          []byte
	L7Bindings  int            `json:"l7_bindings,omitempty"`
	RequireIPS  bool           `json:"require_ips,omitempty"`
	RX          []RXAssignment `json:"rx,omitempty"`
	HugePages2M int            `json:"huge_pages_2m,omitempty"`
	ReturnOnly  string         `json:"return_only,omitempty"`
	Bindings    []ACLStep      `json:",omitempty"`
	Activate    []string       `json:",omitempty"`
	Startup     string         `json:"startup"`
	Interfaces  []string       `json:"interfaces"`
	Commands    []string       `json:"commands"`
	Ports       [2]string      `json:"ports"`
}

func validIP(ip netip.Addr) bool { return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLoopback() }

// Both addresses of a point-to-point /31 are usable.
func usable(p netip.Prefix, a netip.Addr) bool {
	return p.Contains(a) && (p.Bits() == 31 || (p.Masked().Addr() != a && p.Contains(a.Next())))
}
func links(c Config) ([2]netip.Prefix, error) {
	var result [2]netip.Prefix
	for i, s := range []string{c.Inside, c.Outside} {
		p, e := netip.ParsePrefix(s)
		if e != nil || !validIP(p.Addr()) || p.Bits() == 0 || p.Bits() > 31 || !usable(p, p.Addr()) {
			return result, fmt.Errorf("порт fast%d: укажите адрес IPv4 с префиксом", i)
		}
		result[i] = p
	}
	if result[0].Overlaps(result[1]) {
		return result, errors.New("подсети портов пересекаются")
	}
	return result, nil
}

func (c Config) ports() (Plan, error) {
	var p Plan
	if c.CPU < 0 || c.CPU > 4095 {
		return p, errors.New("недопустимый CPU")
	}
	if c.Engine != "dpdk" && len(c.PCI) > 0 {
		return p, errors.New("PCI доступен только для DPDK")
	}
	plugins := "plugin default { disable } plugin acl_plugin.so { enable } plugin nat_plugin.so { enable } plugin dhcp_plugin.so { enable } plugin ping_plugin.so { enable }"
	extra := ""
	switch c.Engine {
	case "dpdk", "dpdk-null":
		plugins += " plugin dpdk_plugin.so { enable }"
		if c.Engine == "dpdk-null" {
			extra = "dpdk { no-pci no-hugetlb vdev net_null0 vdev net_null1 }\n"
			p.Ports = [2]string{"Ethernet0", "Ethernet1"}
		} else {
			if len(c.PCI) != 2 || !bdf.MatchString(c.PCI[0]) || !bdf.MatchString(c.PCI[1]) || c.PCI[0] == c.PCI[1] {
				return p, errors.New("для DPDK нужны два различных PCI BDF")
			}
			p.Ports = [2]string{"gfw0", "gfw1"}
			extra = fmt.Sprintf("dpdk { dev %s { name gfw0 } dev %s { name gfw1 } }\n", c.PCI[0], c.PCI[1])
		}
	case "af-packet":
		plugins += " plugin af_packet_plugin.so { enable }"
		p.Ports = [2]string{"host-fast0", "host-fast1"}
		p.Interfaces = []string{"create host-interface name fast0", "create host-interface name fast1"}
	case "af-xdp":
		plugins += " plugin af_xdp_plugin.so { enable }"
		for i := range p.Ports {
			p.Ports[i] = fmt.Sprintf("gfw%d", i)
			p.Interfaces = append(p.Interfaces, fmt.Sprintf("create interface af_xdp host-if fast%d name %s num-rx-queues all no-zero-copy mac-reuse", i, p.Ports[i]))
		}
	default:
		return p, errors.New("неизвестный движок")
	}
	if c.Mirror {
		if c.Engine != "af-packet" {
			plugins += " plugin af_packet_plugin.so { enable }"
		}
	}
	p.Startup = fmt.Sprintf("unix { nodaemon cli-listen %s runtime-dir %s }\ncpu { main-core %d }\nbuffers { buffers-per-numa 16384 page-size default }\nplugins { %s }\n%s", Socket, Dir, c.CPU, plugins, extra)
	return p, nil
}
func (c Config) routes(p *Plan) error {
	pair, e := links(c)
	if e != nil {
		return e
	}
	for i, link := range pair {
		p.Commands = append(p.Commands, fmt.Sprintf("set interface ip address %s %s", p.Ports[i], link))
	}
	if len(c.Routes) > 256 {
		return errors.New("слишком много маршрутов")
	}
	seen := map[netip.Prefix]int{}
	for _, r := range c.Routes {
		dst, e := netip.ParsePrefix(r.Prefix)
		via, err := netip.ParseAddr(r.Via)
		if _, exists := seen[dst]; e != nil || err != nil || !dst.Addr().Is4() || dst != dst.Masked() || !validIP(via) || exists {
			return errors.New("нужны уникальная сеть IPv4 и адрес следующего узла")
		}

		i := 0
		if pair[1].Contains(via) {
			i = 1
		}
		if !usable(pair[i], via) || pair[i].Addr() == via {
			return errors.New("недоступный следующий узел")
		}
		// Do not permit a more specific outside route within the
		// inside ACL. It would allow a hairpin on fast1.
		if i == 0 && dst.Overlaps(pair[1]) {
			return errors.New("внутренний маршрут охватывает внешнюю сеть")
		}
		for other, side := range seen {
			if i != side && dst.Overlaps(other) && ((i == 0 && dst.Bits() < other.Bits()) || (side == 0 && other.Bits() < dst.Bits())) {
				return errors.New("внешний маршрут вложен во внутреннюю сеть")
			}
		}
		seen[dst] = i
		for _, local := range pair {
			if local.Contains(dst.Addr()) && dst.Bits() >= local.Bits() {
				return errors.New("маршрут перекрывает локальную сеть")
			}
		}
		p.Commands = append(p.Commands, fmt.Sprintf("ip route add %s via %s %s", dst, via, p.Ports[i]))
	}
	return nil
}
func (p Plan) String() string {
	return p.Startup + strings.Join(p.Interfaces, "\n") + "\n" + strings.Join(p.Commands, "\n") + "\n"
}

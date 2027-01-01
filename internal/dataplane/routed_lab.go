package dataplane

import (
	"fmt"
	"net/netip"
	"strings"
)

// RoutedLabPlan is only for the isolated native VPP qualification binary.
// Inside is the transit link to the Linux VPN router. Outside is the test
// service LAN. The existing journal names these directions wan and lan.
// Keep endpoints disconnected until the policy, WAL and FIB are verified.
type RoutedLabPlan struct {
	DirectPlan
	Mirrors           []string // VPP CLI, creates TAP mirrors after inspection is active
	Linux             []string // ip arguments, inside the empty control namespace only
	Install, Withdraw string
}

// CompileRoutedLab never translates or silently removes a NAT rule. Routes
// are imported via a paired next hop, independent of VyOS route-no-paths.
func CompileRoutedLab(c DirectConfig, vpn netip.Prefix, via netip.Addr) (RoutedLabPlan, error) {
	var zero RoutedLabPlan
	if c.XSKQueues != 0 || c.IPSQueues != 0 || c.InterfaceSNAT || c.LargeBurst {
		return zero, fmt.Errorf("проверка LCP требует отдельную пару AF_PACKET без SNAT и memif")
	}
	pair, err := links(Config{Inside: c.Inside, Outside: c.Outside})
	if err != nil {
		return zero, err
	}
	if !validIP(via) || !usable(pair[0], via) || via == pair[0].Addr() ||
		!validIP(vpn.Addr()) || vpn.Bits() < 1 || vpn != vpn.Masked() || vpn.Overlaps(pair[0]) || vpn.Overlaps(pair[1]) {
		return zero, fmt.Errorf("проверьте сеть VPN и адрес следующего шлюза на транзитном соединении")
	}
	cpus, err := directCPUs(c)
	if err != nil {
		return zero, err
	}
	inside, outside, err := directZones(c.Policy)
	if err != nil {
		return zero, err
	}
	for _, n := range c.Policy.NAT {
		if n.Enabled {
			return zero, fmt.Errorf("правило NAT %s несовместимо с маршрутизацией без преобразования адресов", n.ID)
		}
	}
	for _, r := range c.Policy.Rules {
		if !r.Enabled || r.L7 == nil {
			continue
		}
		supported := r.Protocol == "udp" && r.L7.Unknown == "drop" && len(r.L7.Groups) > 0 && len(r.L7.Except) == 0
		for _, g := range r.L7.Groups {
			supported = supported && len(g.Categories) == 0 && len(g.HostSuffixes) == 0 && len(g.Apps) == 1 && strings.EqualFold(g.Apps[0], "dns")
		}
		if !supported {
			return zero, fmt.Errorf("правило %s выходит за пределы проверки DNS в стенде LCP", r.ID)
		}
	}
	p, err := directPolicy(c.Policy, inside, outside, false)
	if err != nil {
		return zero, err
	}
	if p.L7Bindings == 0 {
		return zero, fmt.Errorf("проверка LCP требует политику L7")
	}
	page := "2M"
	if c.SmallPages {
		page = "default"
	}
	p.Startup = fmt.Sprintf("unix { nodaemon cli-listen %s runtime-dir %s }\ncpu { main-core %d corelist-workers %s }\nplugins { plugin default { disable } plugin tap_plugin.so { enable } plugin linux_cp_plugin.so { enable } plugin linux_nl_plugin.so { enable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }\nbuffers { buffers-per-numa 16384 page-size %s }\n", Socket, Dir, c.CPU, workerList(cpus), page)
	var mirrors, linux []string
	for k, port := range []string{"lanp", "wanp"} {
		iface := "host-" + port
		tap := "lcp-" + port
		p.Prepare = append(p.Prepare, hostRing(port, 8192), fmt.Sprintf("set interface mac address %s 02:00:00:00:0%d:01", iface, k+1),
			"set interface rx-mode "+iface+" polling")
		p.Place = append(p.Place, "set interface rx-placement "+iface+" queue 0 worker 1")
		mirrors = append(mirrors, "lcp create "+iface+" host-if "+tap)
		p.Activate = append(p.Activate, "set interface state "+iface+" up")
		linux = append(linux, "link set dev "+tap+" up addrgenmode none", "addr add "+pair[k].String()+" dev "+tap)
	}
	p.Prepare = append(p.Prepare, "gfw audit host-wanp host-lanp")
	route := vpn.String() + " via " + via.String() + " dev lcp-lanp"
	return RoutedLabPlan{DirectPlan: p, Mirrors: mirrors, Linux: linux,
		Install: "route add " + route, Withdraw: "route del " + route}, nil
}

package dataplane

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/rkislov/gfw/internal/policy"
)

// DirectConfig describes a dedicated IPv4 test pair. There is deliberately
// no device/PCI selector and no fallback to the host's Linux forwarding path.
// LAN rules see return traffic after reverse NAT. WAN rules see original tuples.
type DirectConfig struct {
	CPU             int
	Workers         []int
	LargeBurst      bool // 10 s saturation trial, separate from the steady-state profile.
	SmallPages      bool // Explicit baseline for the lab. Otherwise require 2 MiB buffers.
	XSKQueues       int  // Dedicated, symmetric AF_XDP ports, strict zero-copy. Zero keeps AF_PACKET.
	IPSQueues       int  // Number of matched RX/TX queue pairs per memif. Default 2.
	InterfaceSNAT   bool // Dedicated WAN. Use only its own address for NAT44.
	Inside, Outside string
	Policy          policy.Config
}

// DirectPlan is distinct from a Linux inline fabric. Activate must only run
// once both policy images, optional L7, return guard and both IPS links are up.
type DirectPlan struct {
	Startup                           string
	Prepare, Inspect, Place, Activate []string
	IPSQueues                         int
	Bindings                          []ACLStep
	L7                                []byte
	L7Bindings                        int
}

func CompileDirect(c DirectConfig) (DirectPlan, error) {
	switch c.XSKQueues {
	case 0:
	case 1, 2, 4, 8:
		if c.SmallPages {
			return DirectPlan{}, fmt.Errorf("профиль AF_XDP zero-copy требует HugePages 2 МиБ")
		}
	default:
		return DirectPlan{}, fmt.Errorf("для AF_XDP укажите 1, 2, 4 или 8 очередей на каждом порту")
	}
	queues := c.IPSQueues
	if queues == 0 {
		queues = 2
	}
	switch queues {
	case 1, 2, 4, 8:
	default:
		return DirectPlan{}, fmt.Errorf("число очередей IPS на порт должно быть 1, 2, 4 или 8")
	}
	pair, err := links(Config{Inside: c.Inside, Outside: c.Outside})
	if err != nil {
		return DirectPlan{}, err
	}
	fw := c.Policy
	inside, outside, err := directZones(fw)
	if err != nil {
		return DirectPlan{}, err
	}
	var snat string
	for _, n := range fw.NAT {
		if !n.Enabled {
			continue
		}
		want := policy.NAT{ID: n.ID, Name: n.Name, Enabled: true, Type: "snat", SourceZone: inside, DestinationZone: outside, Protocol: "any", TranslatedAddress: n.TranslatedAddress}
		if snat != "" || n != want {
			return DirectPlan{}, fmt.Errorf("правило %s несовместимо с единственным общим SNAT из LAN в WAN", n.ID)
		}
		snat = n.TranslatedAddress
	}
	pool, err := netip.ParseAddr(snat)
	if err != nil || !validIP(pool) || !usable(pair[1], pool) {
		return DirectPlan{}, fmt.Errorf("для SNAT нужен действительный адрес в сети WAN")
	}
	natAddress := "nat44 add address " + pool.String()
	if c.InterfaceSNAT {
		if pool != pair[1].Addr() {
			return DirectPlan{}, fmt.Errorf("для SNAT через интерфейс укажите адрес WAN")
		}
		natAddress = "nat44 add interface address host-wanp"
	} else if pool == pair[1].Addr() {
		return DirectPlan{}, fmt.Errorf("для SNAT нужен отдельный адрес в сети WAN")
	}
	cpus, err := directCPUs(c)
	if err != nil {
		return DirectPlan{}, err
	}
	p, err := directPolicy(fw, inside, outside, c.LargeBurst)
	if err != nil {
		return DirectPlan{}, err
	}
	p.IPSQueues = queues
	page := "2M"
	if c.SmallPages {
		page = "default"
	}
	driver := "af_packet"
	if c.XSKQueues > 0 {
		driver = "af_xdp"
	}
	p.Startup = fmt.Sprintf("unix { nodaemon cli-listen %s runtime-dir %s }\ncpu { main-core %d corelist-workers %s }\nplugins { plugin default { disable } plugin memif_plugin.so { enable } plugin nat_plugin.so { enable } plugin %s_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }\nbuffers { buffers-per-numa 65536 page-size %s }\n", Socket, Dir, c.CPU, workerList(cpus), driver, page)
	for n := range 2 {
		p.Prepare = append(p.Prepare,
			fmt.Sprintf("create memif socket id %d filename %s/ips%d.sock", n+1, Dir, n),
			fmt.Sprintf("create interface memif id %d socket-id %d master rx-queues %d tx-queues %d ring-size 8192 buffer-size 2048", n, n+1, queues, queues),
			fmt.Sprintf("set interface state memif%d/%d up", n+1, n))
		// The peer negotiates the real number of rings at connect time.
		// Keep the outside ports administratively down until placement is verified.
		iface := fmt.Sprintf("memif%d/%d", n+1, n)
		for q := range queues {
			p.Place = append(p.Place, fmt.Sprintf("set interface rx-placement %s queue %d worker %d", iface, q, n),
				fmt.Sprintf("set interface tx-queue %s queue %d threads 0-2", iface, q))
		}
		p.Place = append(p.Place, "set interface tx-hash "+iface+" hash-name gfw-ips-sym")
	}
	for q := range max(1, c.XSKQueues) {
		p.Place = append(p.Place, fmt.Sprintf("set interface rx-placement host-lanp queue %d worker 0", q),
			fmt.Sprintf("set interface rx-placement host-wanp queue %d worker 1", q))
	}
	// No xconnect between inspection ports. A missing IPS peer breaks the
	// path. There is no route connecting the two external AF_PACKET ports.
	rxFrames := 65536
	if c.LargeBurst {
		// Keep a 10 s, 875350-packet test burst at the AF_PACKET ingress
		// while IPS regulates admission. 1.75 GiB per socket, lab only.
		rxFrames = 917504
	}
	for _, name := range []string{"lanp", "wanp"} {
		if c.XSKQueues > 0 {
			// Bind all NIC queues. The launcher must check the actual queue
			// count and placement before activation. Never retry in copy mode.
			p.Prepare = append(p.Prepare, fmt.Sprintf("create interface af_xdp host-if %s name host-%s num-rx-queues all rx-queue-size 1024 tx-queue-size 1024 zero-copy", name, name))
		} else {
			p.Prepare = append(p.Prepare, hostRing(name, rxFrames))
		}
	}
	p.Prepare = append(p.Prepare,
		"set interface mac address memif2/1 02:00:00:00:01:01",
		"set interface mac address host-wanp 02:00:00:00:02:01",
		"set interface l2 xconnect host-lanp memif1/0",
		"set interface l2 xconnect memif1/0 host-lanp",
		"set interface ip address memif2/1 "+pair[0].String(),
		"set interface ip address host-wanp "+pair[1].String(),
		// All queues on the router-side memif and WAN
		// belong to worker 1. Keep session ownership local to their RX.
		"set nat workers 1",
		"nat44 plugin enable sessions 65536",
		natAddress,
		"set interface nat44 in memif2/1 out host-wanp",
		"set interface rx-mode host-lanp polling",
		"set interface rx-mode host-wanp polling",
		"gfw audit memif1/0 memif2/1")
	p.Activate = []string{fmt.Sprintf("gfw ips-credit queues %d", queues),
		"set interface state host-lanp up", "set interface state host-wanp up"}
	return p, nil
}

func directCPUs(c DirectConfig) ([]int, error) {
	cpus := slices.Sorted(slices.Values(c.Workers))
	if len(cpus) != 2 || cpus[0] < 1 || cpus[1] > 1023 || cpus[0] == cpus[1] || c.CPU < 1 || c.CPU > 1023 || slices.Contains(cpus, c.CPU) {
		return nil, fmt.Errorf("для VPP нужны три разных CPU с резервом CPU 0")
	}
	return cpus, nil
}

func directZones(fw policy.Config) (string, string, error) {
	// Validate the full ordered source before splitting it. Never reuse
	// Linux rules from a different zone pair or import just a permissive subset.
	if !fw.PacketAudit || !fw.Stateful || fw.DefaultForward != "drop" || fw.DefaultInput != "drop" || fw.AuditLocal || fw.AuditTickets || fw.Flowtable != nil || fw.SecurityFeed != nil || fw.Quarantine != nil {
		return "", "", fmt.Errorf("для прямого канала нужна отдельная политика транзита с аудитом и запретом по умолчанию")
	}
	if err := policy.ValidateEgress(fw); err != nil {
		return "", "", err
	}
	var inside, outside string
	for _, zone := range fw.Zones {
		if len(zone.Interfaces) == 0 {
			continue
		}
		switch {
		case slices.Equal(zone.Interfaces, []string{"lanp"}) && zone.Kind == "lan" && inside == "":
			inside = zone.ID
		case slices.Equal(zone.Interfaces, []string{"wanp"}) && zone.Kind == "wan" && outside == "":
			outside = zone.ID
		default:
			return "", "", fmt.Errorf("зона %s не принадлежит выделенной паре lanp и wanp", zone.ID)
		}
	}
	if inside == "" || outside == "" {
		return "", "", fmt.Errorf("задайте зоны для lanp и wanp")
	}
	return inside, outside, nil
}

func directPolicy(fw policy.Config, inside, outside string, large bool) (DirectPlan, error) {
	backlog := 32768
	if large {
		backlog = 524288
	}
	// The return-state guard in this topology covers TCP and UDP only.
	// Never silently compile a wider permit for an unsupported protocol.
	lan := EgressRules{Addresses: fw.AddressGroups, Services: fw.ServiceGroups}
	wan := lan
	for _, r := range fw.Rules {
		if !r.Enabled {
			continue
		}
		if r.Chain != "forward" || r.Family != "ipv4" || (r.Protocol != "tcp" && r.Protocol != "udp") {
			return DirectPlan{}, fmt.Errorf("прямой канал VPP поддерживает транзит TCP и UDP по IPv4, проверьте правило %s", r.ID)
		}
		var leg *EgressRules
		switch {
		case r.SourceZone == inside && r.DestinationZone == outside:
			leg = &wan
		case r.SourceZone == outside && r.DestinationZone == inside:
			leg = &lan
		default:
			return DirectPlan{}, fmt.Errorf("укажите обе зоны транзита для правила %s", r.ID)
		}
		r.SourceZone, r.DestinationZone = "", ""
		leg.Rules = append(leg.Rules, r)
	}
	var rules Plan
	if err := rules.compilePacketRules(lan, wan); err != nil {
		return DirectPlan{}, err
	}
	p := DirectPlan{Bindings: rules.Bindings, L7: rules.L7Image(), L7Bindings: rules.L7Bindings}
	p.Inspect = []string{"gfw policy wan", "gfw policy lan"}
	if len(p.L7) > 0 {
		p.Inspect = append(p.Inspect, "gfw l7-load")
	}
	p.Inspect = append(p.Inspect, "gfw return-only lan", fmt.Sprintf("gfw wal-async backlog %d", backlog))
	return p, nil
}

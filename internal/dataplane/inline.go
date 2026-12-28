package dataplane

import (
	"fmt"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

// InlinePlan is for an isolated fabric namespace. Linux owns routing,
// conntrack and every verdict. Each xconnect ends on the same side of
// the firewall. Neither VPP nor a missing worker can bridge LAN to WAN.
type InlinePlan struct {
	NFT      string
	Startup  string
	Commands []string
	Activate []string
}

func CompileInline(engine string, c policy.Config, s policy.Safety, rev int64) (InlinePlan, error) {
	if !c.PacketAudit || rev < 1 {
		return InlinePlan{}, fmt.Errorf("требуется аудит пакетов и положительная ревизия")
	}
	nft, err := policy.CompileLogged(c, s, rev)
	if err != nil {
		return InlinePlan{}, err
	}
	p := InlinePlan{NFT: nft}
	switch engine {
	case "linux":
		return p, nil
	case "vpp", "dpdk":
	default:
		return InlinePlan{}, fmt.Errorf("неизвестный режим транзита")
	}
	plugins := "plugin default { disable } plugin af_packet_plugin.so { enable }"
	var dpdk strings.Builder
	if engine == "dpdk" {
		plugins += " plugin dpdk_plugin.so { enable } plugin memif_plugin.so { enable }"
		dpdk.WriteString("dpdk { no-pci no-hugetlb")
		p.Commands = append(p.Commands, "create memif socket id 1 filename /tmp/vpp-audit/dp.sock")
		for i := range 4 {
			fmt.Fprintf(&dpdk, " vdev net_memif%d,role=client,id=%d,socket=/tmp/vpp-audit/dp.sock,socket-abstract=no", i, i)
			p.Commands = append(p.Commands, fmt.Sprintf("create interface memif id %d socket-id 1 master", i), fmt.Sprintf("set interface state memif1/%d up", i), fmt.Sprintf("set interface state Ethernet%d up", i))
		}
		dpdk.WriteString(" }\n")
	}
	p.Startup = "unix { nodaemon cli-listen /tmp/audit.sock runtime-dir /tmp/vpp-audit }\ncpu { main-core 0 }\nbuffers { buffers-per-numa 8192 page-size default }\nplugins { " + plugins + " }\n" + dpdk.String()
	pair := func(a, b string) {
		p.Commands = append(p.Commands, "set interface l2 xconnect "+a+" "+b, "set interface l2 xconnect "+b+" "+a)
	}
	for i, side := range []string{"lan", "wan"} {
		for _, n := range []string{side + "p", side + "f"} {
			p.Commands = append(p.Commands, "create host-interface name "+n)
			p.Activate = append(p.Activate, "set interface state host-"+n+" up")
		}
		if engine == "dpdk" {
			pair("host-"+side+"p", fmt.Sprintf("memif1/%d", 2*i))
			pair(fmt.Sprintf("Ethernet%d", 2*i), fmt.Sprintf("Ethernet%d", 2*i+1))
			pair(fmt.Sprintf("memif1/%d", 2*i+1), "host-"+side+"f")
		} else {
			pair("host-"+side+"p", "host-"+side+"f")
		}
	}
	return p, nil
}

package dataplane

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

// InlinePlan is for an isolated fabric namespace. Linux owns routing,
// conntrack and mandatory security checks. Optional egress ACLs can only
// reject more packets. Each xconnect ends on the same side of
// the firewall. Neither VPP nor a missing worker can bridge LAN to WAN.
type InlinePlan struct {
	NFT      string
	Startup  string
	Commands []string
	Activate []string
	Egress   []ACLStep `json:",omitempty"`
}

func CompileInline(engine string, c policy.Config, s policy.Safety, rev int64) (InlinePlan, error) {
	return CompileInlineQueues(engine, c, s, rev, 1)
}

func CompileInlineQueues(engine string, c policy.Config, s policy.Safety, rev int64, lanes int) (InlinePlan, error) {
	if !c.PacketAudit || rev < 1 {
		return InlinePlan{}, fmt.Errorf("требуется аудит пакетов и положительная ревизия")
	}
	nft, err := policy.CompileLoggedQueues(c, s, rev, lanes)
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
	plugins := "plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable }"
	buffers := 8192
	var dpdk strings.Builder
	if engine == "dpdk" {
		// Four virtual links can build up a backlog while a worker waits
		// for its durable ACK. Give both memif endpoints 2^14 slots.
		buffers = 131072
		plugins += " plugin dpdk_plugin.so { enable } plugin memif_plugin.so { enable }"
		dpdk.WriteString("dpdk { no-pci no-hugetlb")
		p.Commands = append(p.Commands, "create memif socket id 1 filename /tmp/vpp-audit/dp.sock")
		for i := range 4 {
			fmt.Fprintf(&dpdk, " vdev net_memif%d,role=client,id=%d,socket=/tmp/vpp-audit/dp.sock,socket-abstract=no,rsize=14", i, i)
		}
		// Rotate the WAN pair before bringing links up. VPP assigns queues
		// round-robin at creation. Avoid moving live interrupt queues.
		for _, i := range []int{0, 1, 3, 2} {
			p.Commands = append(p.Commands, fmt.Sprintf("create interface memif id %d socket-id 1 ring-size 16384 master", i), fmt.Sprintf("set interface state memif1/%d up", i), fmt.Sprintf("set interface state Ethernet%d up", i))
		}
		dpdk.WriteString(" }\n")
	}
	p.Startup = "unix { nodaemon cli-listen /tmp/audit.sock runtime-dir /tmp/vpp-audit }\ncpu { main-core 0 }\nbuffers { buffers-per-numa " + strconv.Itoa(buffers) + " page-size default }\nplugins { " + plugins + " }\n" + dpdk.String()
	pair := func(a, b string) {
		p.Commands = append(p.Commands, "set interface l2 xconnect "+a+" "+b, "set interface l2 xconnect "+b+" "+a)
	}
	for i, side := range []string{"lan", "wan"} {
		ports := [2]string{side + "f", side + "p"}
		if i == 1 {
			ports[0], ports[1] = ports[1], ports[0]
		}
		for _, n := range ports {
			// V3 retires partially filled blocks on a timer. When VPP waits
			// for a durable ACK this can exhaust the block ring at low pps.
			// V2 reuses individual slots. These veth legs use a 1500-byte MTU.
			p.Commands = append(p.Commands, hostRing(n, 0))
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
	p.Commands = append(p.Commands, "gfw audit host-wanp host-lanp")
	return p, nil
}

// ACLStep requires a fresh VPP instance. Check the returned index, list
// length and binding for each step before running Activate.
type ACLStep struct {
	image  []byte
	Side   string
	Index  int
	Count  int
	Create string
	Attach string
}

// Both physical and virtual fabrics bind the same immutable rule order to
// the VPP ACL and to the audit module. Never attach only one representation.
func (a *PortACL) binding(index int, side, host string) (ACLStep, error) {
	var image []byte
	var err error
	if len(a.entries) > 0 {
		image, err = a.policyImage()
	} else {
		image, err = a.UDPImage()
	}
	if err != nil {
		return ACLStep{}, err
	}
	return ACLStep{image: image, Side: side, Index: index, Count: a.count(), Create: a.VPP(), Attach: fmt.Sprintf("set acl-plugin interface %s input acl %d", host, index)}, nil
}

// AuditImage returns a copy to keep the policy used for live validation immutable.
func (step ACLStep) AuditImage() []byte { return append([]byte(nil), step.image...) }

// WithACLs compiles both egress legs or returns no usable plan.
func (p InlinePlan) WithACLs(wan, lan *PortACL) (InlinePlan, error) {
	if p.NFT == "" || len(p.Egress) != 0 || strings.Contains(p.NFT, "table inet audit_acl ") ||
		wan == nil || lan == nil || wan.count() == 0 || lan.count() == 0 {
		return InlinePlan{}, fmt.Errorf("требуется новый план с аудитом и обе ACL")
	}
	if p.Startup == "" {
		p.NFT += "\ntable inet audit_acl { chain denied { counter drop; }\n chain leg { type filter hook postrouting priority 110; policy accept; }\n}\n"
	} else {
		p.Startup = strings.Replace(p.Startup, "plugin default { disable }", "plugin default { disable } plugin acl_plugin.so { enable }", 1)
	}
	for i, acl := range []*PortACL{wan, lan} {
		side := []string{"wan", "lan"}[i]
		if p.Startup == "" {
			body, err := acl.NFT(side + "0")
			if err != nil {
				return InlinePlan{}, err
			}
			p.NFT += body
		} else {
			step, err := acl.binding(i, side, "host-"+side+"f")
			if err != nil {
				return InlinePlan{}, err
			}
			p.Egress = append(p.Egress, step)
		}
	}
	return p, nil
}

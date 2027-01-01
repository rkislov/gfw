package dataplane

import (
	"fmt"
	"slices"
)

const afInline = "af-packet-inline"

// AF_PACKET uses one RX queue per netdev. Create opposite directions
// alternately so each worker receives one complete direction on two CPUs.
var afNames = [...]string{"lanf", "lanp", "wanp", "wanf"}

func hostRing(name string, frames int) string {
	if frames == 0 || (name != "lanp" && name != "wanp") {
		frames = 8192
	}
	return fmt.Sprintf("create host-interface name %s v2 rx-size 2048 rx-per-block %d qdisc-bypass-disable", name, frames)
}

func (c Config) packetPlan() (Plan, error) {
	h := c.Inline
	switch h.AFPacketRX {
	case 0, 8192, 16384, 32768, 65536:
	default:
		return Plan{}, fmt.Errorf("для входных колец AF_PACKET допустимы 8192, 16384, 32768 или 65536 кадров")
	}
	if len(c.PCI) != 0 || h.RotateWAN || h.Descriptors != 0 || h.RSS != "" || h.TXQueues != 0 || h.RXQueues != 0 {
		return Plan{}, fmt.Errorf("AF_PACKET использует интерфейсы Linux без параметров DPDK")
	}
	if len(h.Workers) > len(afNames) {
		return Plan{}, fmt.Errorf("для четырёх портов AF_PACKET выберите от одного до четырёх рабочих CPU")
	}
	p := Plan{Ports: [2]string{"host-lanp", "host-wanp"}, ReturnOnly: h.ReturnOnly}
	p.RequireIPS = h.RequireIPS
	p.Startup = fmt.Sprintf("unix { nodaemon cli-listen %s runtime-dir %s }\ncpu { main-core %d corelist-workers %s }\nbuffers { buffers-per-numa %d page-size default }\nplugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }\n", Socket, Dir, c.CPU, workerList(slices.Sorted(slices.Values(h.Workers))), h.buffers())
	for _, name := range afNames {
		p.Interfaces = append(p.Interfaces, hostRing(name, h.AFPacketRX))
	}
	if err := p.compilePacketRules(h.LAN, h.WAN); err != nil {
		return Plan{}, err
	}
	for i, side := range []string{"lan", "wan"} {
		inner, outer := "host-"+side+"f", p.Ports[i]
		p.Commands = append(p.Commands, "set interface l2 xconnect "+inner+" "+outer, "set interface l2 xconnect "+outer+" "+inner)
		p.Activate = append(p.Activate, "set interface state "+inner+" up")
	}
	p.Commands = append(p.Commands, "gfw packet-buffers", "gfw audit "+p.Ports[1]+" "+p.Ports[0])
	if h.AFPacketIdle {
		// In interrupt mode the epoll node can defer checking descriptors
		// for many dispatch iterations. Check each RX ring on every wake.
		for _, name := range afNames {
			p.Commands = append(p.Commands, "set interface rx-mode host-"+name+" polling")
		}
		p.Commands = append(p.Commands, "gfw packet-idle on")
	}
	for _, port := range p.Ports {
		p.Activate = append(p.Activate, "set interface state "+port+" up")
	}
	return p, nil
}

// Both paths use the same validated, immutable ACL and L7 images. The
// direct path attaches them on the inside of NAT in both directions.
func (p *Plan) compilePacketRules(lan, wan EgressRules) error {
	var bindings []VPPBinding
	for i, leg := range []EgressRules{lan, wan} {
		side := []string{"lan", "wan"}[i]
		// The output module applies L7 after the ordered ACL permits the
		// packet. Keep the source configuration immutable, even
		// when the two legs share the same underlying slice.
		cloned := false
		for j, rule := range leg.Rules {
			if !rule.Enabled || rule.L7 == nil {
				continue
			}
			if rule.Action != "accept" || rule.Protocol != "tcp" && rule.Protocol != "udp" {
				return fmt.Errorf("VPP L7: для правила %s требуется разрешённый транзит TCP или UDP", rule.ID)
			}
			if !cloned {
				leg.Rules = slices.Clone(leg.Rules)
				cloned = true
			}
			bindings = append(bindings, VPPBinding{Side: side, Rule: rule.ID, Policy: *rule.L7})
			leg.Rules[j].L7 = nil
		}
		acl, err := compileLeg(leg, true)
		if err != nil {
			return err
		}
		// One decision in the audit module, per direction. A second
		// input ACL would silently drop packets ahead of the durable record.
		image, err := acl.policyImage()
		if err != nil {
			return err
		}
		p.Bindings = append(p.Bindings, ACLStep{Index: i, Side: side, Count: len(acl.entries), image: image})
	}
	if len(bindings) != 0 {
		image, err := CompileVPPL7(bindings)
		if err != nil {
			return err
		}
		p.l7 = image
		p.L7Bindings = len(bindings)
	}
	return nil
}

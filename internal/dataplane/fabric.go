package dataplane

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

// InlineHardware is an opt-in fabric for two pre-assigned PCI devices.
// Traffic enters Linux on lan0/wan0. No command connects the PCI ports to
// each other. Linux remains the only owner of the primary firewall policy.
type InlineHardware struct {
	Workers []int       `json:"workers"`
	LAN     EgressRules `json:"lan"`
	WAN     EgressRules `json:"wan"`
}

func (c Config) fabricPlan() (Plan, error) {
	h := c.Inline
	if h == nil || len(h.Workers) < 1 || len(h.Workers) > 32 || c.Mirror || len(c.Routes) != 0 || c.Inside != "" || c.Outside != "" {
		return Plan{}, fmt.Errorf("dpdk-inline требует рабочие CPU и обе выходные ACL. Адреса и маршруты остаются в Linux")
	}
	if !c.Policy.PacketAudit || len(c.Policy.Rules) != 0 || len(c.Policy.NAT) != 0 || len(c.Policy.AddressGroups) != 0 || len(c.Policy.ServiceGroups) != 0 || c.Policy.SecurityFeed != nil || c.Policy.Quarantine != nil {
		return Plan{}, fmt.Errorf("выберите строгий аудит. Основные правила задаются только в МСЭ Linux")
	}
	for _, z := range c.Policy.Zones {
		if len(z.Interfaces) != 0 {
			return Plan{}, fmt.Errorf("назначьте интерфейсы зон только в МСЭ Linux")
		}
	}
	if err := policy.Validate(c.Policy); err != nil {
		return Plan{}, err
	}
	if len(c.PCI) != 2 || !bdf.MatchString(c.PCI[0]) || !bdf.MatchString(c.PCI[1]) || c.PCI[0] == c.PCI[1] {
		return Plan{}, fmt.Errorf("нужны два выделенных PCI BDF")
	}
	seen := map[int]bool{}
	for _, id := range append([]int{c.CPU}, h.Workers...) {
		if id < 0 || id >= 1024 || seen[id] {
			return Plan{}, fmt.Errorf("неверный список CPU для VPP")
		}
		seen[id] = true
	}
	var p Plan
	p.Ports = [2]string{"gfw0", "gfw1"}
	var startup strings.Builder
	fmt.Fprintf(&startup, "unix { nodaemon cli-listen %s runtime-dir %s }\n", Socket, Dir)
	fmt.Fprintf(&startup, "cpu { main-core %d corelist-workers %s }\n", c.CPU, workerList(h.Workers))
	startup.WriteString("buffers { buffers-per-numa 32768 page-size 2M }\nplugins { plugin default { disable } plugin dpdk_plugin.so { enable } plugin af_packet_plugin.so { enable } plugin acl_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }\ndpdk {")
	for i, id := range c.PCI {
		fmt.Fprintf(&startup, " dev %s { name gfw%d num-rx-queues %d num-tx-queues %d }", id, i, len(h.Workers), len(h.Workers))
	}
	startup.WriteString(" }\n")
	p.Startup = startup.String()
	for i, leg := range []EgressRules{h.LAN, h.WAN} {
		acl, err := CompileEgress(leg)
		if err != nil {
			return Plan{}, err
		}
		image, err := acl.policyImage()
		if err != nil {
			return Plan{}, err
		}
		host := fmt.Sprintf("host-fast%d", i)
		p.Interfaces = append(p.Interfaces, fmt.Sprintf("create host-interface name fast%d v2 rx-size 2048 rx-per-block 8192", i))
		p.Commands = append(p.Commands, "set interface l2 xconnect "+host+" "+p.Ports[i], "set interface l2 xconnect "+p.Ports[i]+" "+host)
		p.Bindings = append(p.Bindings, ACLStep{image: image, Side: host, Index: i, Count: acl.count(), Create: acl.VPP(), Attach: fmt.Sprintf("set acl-plugin interface %s input acl %d", host, i)})
	}
	for _, port := range p.Ports {
		for worker := range h.Workers {
			p.Commands = append(p.Commands, fmt.Sprintf("set interface rx-placement %s queue %d worker %d", port, worker, worker))
		}
	}
	p.Commands = append(p.Commands, "gfw audit gfw1 gfw0")
	p.Activate = []string{"set interface state host-fast0 up", "set interface state host-fast1 up", "set interface state gfw0 up", "set interface state gfw1 up"}
	return p, nil
}

func workerList(cores []int) string {
	ids := make([]string, len(cores))
	for i, id := range cores {
		ids[i] = strconv.Itoa(id)
	}
	return strings.Join(ids, ",")
}

func containsCPU(list string, cpu int) bool {
	for _, part := range strings.Split(list, ",") {
		a, b, span := strings.Cut(part, "-")
		low, e := strconv.Atoi(a)
		if e != nil {
			continue
		}
		high := low
		if span {
			high, e = strconv.Atoi(b)
		}
		if e == nil && cpu >= low && cpu <= high {
			return true
		}
	}
	return false
}

func (a Inventory) checkFabric(c Config) error {
	if err := a.CheckPCI(c.PCI); err != nil {
		return err
	}
	if !a.CPU.Active || len(a.CPU.Panel) == 0 || c.Inline == nil {
		return fmt.Errorf("резерв CPU панели не подтверждён")
	}
	numa := ""
	for _, pci := range c.PCI {
		for _, d := range a.Adapters {
			if d.PCI == pci {
				if d.NUMA == "" || d.NUMA == "-1" || numa != "" && numa != d.NUMA {
					return fmt.Errorf("оба порта должны находиться на одном известном узле NUMA")
				}
				numa = d.NUMA
			}
		}
	}
	for _, n := range a.Nodes {
		if n.Name != "node"+numa {
			continue
		}
		if n.Free2M < 256 {
			return fmt.Errorf("нужно не менее 256 свободных HugePages по 2 МиБ на %s", n.Name)
		}
		for _, id := range append([]int{c.CPU}, c.Inline.Workers...) {
			if err := a.CheckCPU(id); err != nil {
				return err
			}
			if !containsCPU(n.CPUs, id) {
				return fmt.Errorf("CPU %d вне %s", id, n.Name)
			}
		}
		return nil
	}
	return fmt.Errorf("недоступна топология NUMA")
}

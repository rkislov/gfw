package dataplane

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/policy"
)

// InlineHardware is an opt-in fabric for two pre-assigned PCI devices.
// Traffic enters Linux on lan0/wan0. No command connects the PCI ports to
// each other. Linux remains the only owner of the primary firewall policy.
type InlineHardware struct {
	RotateWAN    bool        `json:"rotate_wan,omitempty"`
	ReturnOnly   string      `json:"return_only,omitempty"`
	AFPacketRX   int         `json:"af_packet_rx,omitempty"`
	AFPacketIdle bool        `json:"af_packet_idle,omitempty"`
	RequireIPS   bool        `json:"require_ips,omitempty"`
	Descriptors  int         `json:"descriptors,omitempty"`
	RSS          string      `json:"rss,omitempty"`
	TXQueues     int         `json:"tx_queues,omitempty"`
	RXQueues     int         `json:"rx_queues,omitempty"`
	Buffers      int         `json:"buffers_per_numa,omitempty"`
	Workers      []int       `json:"workers"`
	LAN          EgressRules `json:"lan"`
	WAN          EgressRules `json:"wan"`
}

func (h *InlineHardware) txQueues() int {
	if h.TXQueues == 0 {
		return len(h.Workers)
	}
	return h.TXQueues
}

func (h *InlineHardware) queues() int {
	if h.RXQueues == 0 {
		return len(h.Workers)
	}
	return h.RXQueues
}

// Per queue on both ports, reserve one buffer per RX descriptor and
// enough spares for outstanding TX and the next burst on each worker.
func (h *InlineHardware) minimumBuffers() int {
	return h.queues()*max(4096, 2*h.Descriptors+2048) + max(0, h.txQueues()-len(h.Workers))*2*max(h.Descriptors, 1024)
}

func (h *InlineHardware) buffers() int {
	if h.Buffers == 0 {
		b := 32768
		for b < 524288 && b < h.minimumBuffers() {
			b *= 2
		}
		return b
	}
	return h.Buffers
}
func (h *InlineHardware) validateResources() error {
	if h.ReturnOnly != "" && h.ReturnOnly != "lan" && h.ReturnOnly != "wan" {
		return fmt.Errorf("неверная сторона для ответного трафика")
	}
	n := len(h.Workers)
	if h.RotateWAN && n < 2 {
		return fmt.Errorf("для смещения WAN нужны хотя бы два рабочих потока")
	}
	if n < 1 || n > 32 || h.queues() < n || h.queues() > 64 || h.queues()%n != 0 {
		return fmt.Errorf("число RX-очередей должно быть кратно числу потоков и не превышать 64")
	}
	switch h.RSS {
	case "":
	case "ip", "ip-tcp-udp":
		if h.queues() < 2 {
			return fmt.Errorf("для RSS нужны хотя бы две очереди RX на порт")
		}
	default:
		return fmt.Errorf("неизвестный профиль RSS")
	}
	if h.txQueues() < n || h.txQueues() > 64 {
		return fmt.Errorf("нужно от %d до 64 очередей TX на порт", n)
	}
	switch h.Descriptors {
	case 0, 512, 1024, 2048, 4096:
	default:
		return fmt.Errorf("дескрипторы DPDK на очередь должны быть 512, 1024, 2048 или 4096")
	}
	b := h.buffers()
	if b < 32768 || b > 524288 || b&(b-1) != 0 || b < h.minimumBuffers() {
		return fmt.Errorf("число буферов NUMA должно быть степенью двойки от 32768 до 524288, требуется не менее %d", h.minimumBuffers())
	}
	return nil
}

// corelist-workers is a CPU bitmap. Worker indices follow CPU order,
// even when an administrator supplied the list in a different order.
func (h *InlineHardware) rxPlan() []RXAssignment {
	cpus := slices.Sorted(slices.Values(h.Workers))
	out := make([]RXAssignment, len(cpus))
	for i, cpu := range cpus {
		out[i] = RXAssignment{Worker: i, CPU: cpu}
		for q := i; q < h.queues(); q += len(cpus) {
			out[i].Queues = append(out[i].Queues, q)
			if h.RotateWAN {
				out[i].WANQueues = append(out[i].WANQueues, q-i+(i+len(cpus)-1)%len(cpus))
			}
		}
	}
	return out
}
func (h *InlineHardware) minPages() int { return 256 + (h.buffers()-32768)/512 }

func (c Config) fabricPlan() (Plan, error) {
	h := c.Inline
	if h == nil || len(h.Workers) < 1 || len(h.Workers) > 32 || c.Mirror || len(c.Routes) != 0 || c.Inside != "" || c.Outside != "" {
		return Plan{}, fmt.Errorf("Для транзита нужны рабочие CPU и обе выходные ACL. Адреса и маршруты остаются в Linux")
	}
	if err := h.validateResources(); err != nil {
		return Plan{}, err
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
	if c.Engine != afInline && (len(c.PCI) != 2 || !bdf.MatchString(c.PCI[0]) || !bdf.MatchString(c.PCI[1]) || c.PCI[0] == c.PCI[1]) {
		return Plan{}, fmt.Errorf("нужны два выделенных PCI BDF")
	}
	seen := map[int]bool{}
	for _, id := range append([]int{c.CPU}, h.Workers...) {
		if id < 0 || id >= 1024 || seen[id] {
			return Plan{}, fmt.Errorf("неверный список CPU для VPP")
		}
		seen[id] = true
	}
	if c.Engine == afInline {
		return c.packetPlan()
	}
	if h.RequireIPS {
		return Plan{}, fmt.Errorf("обязательная проверка готовности IPS доступна только в режиме AF_PACKET inline")
	}
	if h.AFPacketRX != 0 || h.AFPacketIdle {
		return Plan{}, fmt.Errorf("настройки приёма и простоя AF_PACKET недоступны для DPDK")
	}
	var p Plan
	p.ReturnOnly = h.ReturnOnly
	p.RX, p.HugePages2M = h.rxPlan(), h.minPages()
	p.Ports = [2]string{"gfw0", "gfw1"}
	var startup strings.Builder
	fmt.Fprintf(&startup, "unix { nodaemon cli-listen %s runtime-dir %s }\n", Socket, Dir)
	fmt.Fprintf(&startup, "cpu { main-core %d corelist-workers %s }\n", c.CPU, workerList(slices.Sorted(slices.Values(h.Workers))))
	fmt.Fprintf(&startup, "buffers { buffers-per-numa %d page-size 2M }", h.buffers())
	startup.WriteString("\nplugins { plugin default { disable } plugin dpdk_plugin.so { enable } plugin af_packet_plugin.so { enable } plugin acl_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }\ndpdk {")
	rings := ""
	if h.Descriptors != 0 {
		rings = fmt.Sprintf(" num-rx-desc %d num-tx-desc %d", h.Descriptors, h.Descriptors)
	}
	if h.RSS != "" {
		rings += " rss { ipv4 ipv6"
		if h.RSS == "ip-tcp-udp" {
			rings += " ipv4-tcp ipv4-udp ipv6-tcp ipv6-udp"
		}
		rings += " }"
	}
	for i, id := range c.PCI {
		fmt.Fprintf(&startup, " dev %s { name gfw%d num-rx-queues %d num-tx-queues %d%s }", id, i, h.queues(), h.txQueues(), rings)
	}
	startup.WriteString(" }\n")
	p.Startup = startup.String()
	for i, leg := range []EgressRules{h.LAN, h.WAN} {
		acl, err := CompileEgress(leg)
		if err != nil {
			return Plan{}, err
		}
		host := fmt.Sprintf("host-fast%d", i)
		step, err := acl.binding(i, host, host)
		if err != nil {
			return Plan{}, err
		}
		p.Interfaces = append(p.Interfaces, fmt.Sprintf("create host-interface name fast%d v2 rx-size 2048 rx-per-block 8192", i))
		p.Commands = append(p.Commands, "set interface l2 xconnect "+host+" "+p.Ports[i], "set interface l2 xconnect "+p.Ports[i]+" "+host)
		p.Bindings = append(p.Bindings, step)
	}
	for side, port := range p.Ports {
		for _, assignment := range p.RX {
			queues := assignment.Queues
			if side == 1 && h.RotateWAN {
				queues = assignment.WANQueues
			}
			for _, queue := range queues {
				p.Commands = append(p.Commands, fmt.Sprintf("set interface rx-placement %s queue %d worker %d", port, queue, assignment.Worker))
			}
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

	if !a.CPU.Active || len(a.CPU.Panel) == 0 || c.Inline == nil {
		return fmt.Errorf("резерв CPU панели не подтверждён")
	}
	if err := c.Inline.validateResources(); err != nil {
		return err
	}
	if c.Engine == afInline {
		for _, id := range append([]int{c.CPU}, c.Inline.Workers...) {
			if err := a.CheckCPU(id); err != nil {
				return err
			}
		}
		return nil
	}
	if err := a.CheckPCI(c.PCI); err != nil {
		return err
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
		need := c.Inline.minPages()
		if int(n.Free2M) < need {
			return fmt.Errorf("нужно не менее %d свободных HugePages по 2 МиБ на %s", need, n.Name)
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

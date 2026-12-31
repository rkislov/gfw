// Package dataplane implements the optional, isolated GFW transit engine.
// Inventory never rebinds devices, allocates huge pages or changes queues.
package dataplane

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/tuning"
)

type Port struct {
	Name, PCI, Driver, NUMA, IOMMU string
	RX, TX, VFs, MaxVFs            int
}
type Adapter struct {
	PCI, Driver, NUMA, IOMMU, Reason string
}
type Node struct {
	Name, CPUs     string
	Free2M, Free1G int
}
type Request struct {
	ID string `json:"id"`
}
type Inventory struct {
	PacketSuggestion                       *PacketSuggestion            `json:",omitempty"`
	Suggestions                            map[string]*FabricSuggestion `json:",omitempty"`
	Live                                   *metrics.Transit
	Trial, Ready, Note                     string
	Ports                                  []Port
	Adapters                               []Adapter
	Nodes                                  []Node
	CPU                                    tuning.CPUAllocation
	VFIO, DPDK, VPP, XDPPlugin, DPDKPlugin bool
	HugeTotal, HugeFree, PageKB            int
}

var bdf = regexp.MustCompile("^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\\.[0-7]$")

func Inspect() Inventory { return inventory("/", tuning.CurrentCPUs()) }

func inventory(root string, cpu tuning.CPUAllocation) Inventory {
	paths := func(pattern string) []string { p, _ := filepath.Glob(filepath.Join(root, pattern)); return p }
	read := func(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }
	link := func(p string) string {
		s, e := os.Readlink(p)
		if e != nil {
			return ""
		}
		return filepath.Base(s)
	}
	number := func(p string) int { n, _ := strconv.Atoi(read(p)); return n }
	plugin := func(name string) bool {
		for _, d := range []string{"usr/lib/*/vpp_plugins", "usr/lib/vpp_plugins", "usr/lib64/vpp_plugins"} {
			if len(paths(d+"/"+name+"_plugin.so")) > 0 {
				return true
			}
		}
		return false
	}
	a := Inventory{CPU: cpu, VFIO: len(paths("dev/vfio/vfio")) > 0, DPDK: len(paths("usr/bin/dpdk-testpmd")) > 0, VPP: len(paths("usr/bin/vpp")) > 0 && len(paths("usr/bin/vppctl")) > 0, XDPPlugin: plugin("af_xdp"), DPDKPlugin: plugin("dpdk")}
	for _, line := range strings.Split(read(filepath.Join(root, "proc/meminfo")), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.Atoi(f[1])
		switch f[0] {
		case "HugePages_Total:":
			a.HugeTotal = n
		case "HugePages_Free:":
			a.HugeFree = n
		case "Hugepagesize:":
			a.PageKB = n
		}
	}
	for _, p := range paths("sys/devices/system/node/node[0-9]*") {
		a.Nodes = append(a.Nodes, Node{filepath.Base(p), read(p + "/cpulist"), number(p + "/hugepages/hugepages-2048kB/free_hugepages"), number(p + "/hugepages/hugepages-1048576kB/free_hugepages")})
	}
	for _, p := range paths("sys/class/net/*") {
		if filepath.Base(p) == "lo" {
			continue
		}
		rx, _ := filepath.Glob(p + "/queues/rx-*")
		tx, _ := filepath.Glob(p + "/queues/tx-*")
		d := p + "/device"
		port := Port{Name: filepath.Base(p), Driver: link(d + "/driver"), RX: len(rx), TX: len(tx)}
		if real, e := filepath.EvalSymlinks(d); e == nil {
			for ; real != "/" && real != "."; real = filepath.Dir(real) {
				if bdf.MatchString(filepath.Base(real)) {
					port.PCI = filepath.Base(real)
					port.NUMA = read(real + "/numa_node")
					port.IOMMU = link(real + "/iommu_group")
					port.VFs = number(real + "/sriov_numvfs")
					port.MaxVFs = number(real + "/sriov_totalvfs")
					break
				}
			}
		}
		a.Ports = append(a.Ports, port)
	}
	// Devices bound to VFIO disappear from /sys/class/net. Inspect the PCI
	// bus independently and reject ports still managed by Linux.
	for _, p := range paths("sys/bus/pci/devices/*") {
		id := filepath.Base(p)
		if !bdf.MatchString(id) || !strings.HasPrefix(read(p+"/class"), "0x02") {
			continue
		}
		d := Adapter{PCI: id, Driver: link(p + "/driver"), NUMA: read(p + "/numa_node"), IOMMU: link(p + "/iommu_group")}
		peers, err := os.ReadDir(p + "/iommu_group/devices")
		_, groupErr := os.Stat(filepath.Join(root, "dev/vfio", d.IOMMU))
		switch {
		case d.Driver != "vfio-pci":
			d.Reason = "Порт не выделен для VFIO"
		case d.IOMMU == "" || err != nil || len(peers) != 1 || peers[0].Name() != id:
			d.Reason = "Нет отдельной группы IOMMU"
		case !a.VFIO || groupErr != nil:
			d.Reason = "Группа VFIO недоступна"
		case a.HugeFree == 0:
			d.Reason = "Нет свободных HugePages"
		case !a.VPP || !a.DPDKPlugin:
			d.Reason = "Нужен VPP с плагином DPDK"
		}
		for _, port := range a.Ports {
			if port.PCI == id {
				d.Reason = "Занят Linux · " + port.Name
				break
			}
		}
		a.Adapters = append(a.Adapters, d)
	}
	siblings := func(id int) string {
		return read(fmt.Sprintf("sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", id))
	}
	a.PacketSuggestion = a.suggestPacket(siblings)
	for _, node := range a.Nodes {
		if plan := a.suggestFabric(node, siblings); plan != nil {
			if a.Suggestions == nil {
				a.Suggestions = make(map[string]*FabricSuggestion)
			}
			a.Suggestions[node.Name] = plan
		}
	}
	return a
}

func (a Inventory) CheckPCI(pair []string) error {
	if len(pair) != 2 || pair[0] == pair[1] {
		return fmt.Errorf("нужны два разных выделенных порта")
	}
	for _, id := range pair {
		reason := "сетевой порт не найден"
		for _, d := range a.Adapters {
			if d.PCI == id {
				reason = d.Reason
				break
			}
		}
		if reason != "" {
			return fmt.Errorf("DPDK %s: %s", id, reason)
		}
	}
	return nil
}

func (a Inventory) CheckCPU(id int) error {
	for _, c := range a.CPU.Panel {
		if id == c {
			return fmt.Errorf("CPU %d зарезервирован для панели", id)
		}
	}
	if len(a.CPU.Panel) > 0 {
		for _, c := range a.CPU.Workers {
			if id == c {
				return nil
			}
		}
	}
	return fmt.Errorf("CPU %d недоступен или нет резерва для панели", id)
}

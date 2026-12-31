package dataplane

import "slices"

// Suggest only a draft for two dedicated ports. A VFIO inventory cannot
// attest to hardware RSS features. The live placement check still applies.
type FabricSuggestion struct {
	Main                                int
	Workers                             []int
	RX, TX, Descriptors, Buffers, Pages int
	RSS                                 string
}

// PacketSuggestion is a draft. Leave the other CPUs to the OS, inspection
// and storage. The AF_PACKET path has no VFIO or hugepage requirement.
type PacketSuggestion struct {
	Main        int
	Workers     []int
	Buffers, RX int
}

func (a Inventory) suggestPacket(siblings func(int) string) *PacketSuggestion {
	if !a.CPU.Active || len(a.CPU.Panel) == 0 {
		return nil
	}
	for _, n := range a.Nodes {
		if ids := a.freeCores(n, siblings, 3); len(ids) == 3 {
			return &PacketSuggestion{Main: ids[0], Workers: ids[1:], Buffers: 32768, RX: 8192}
		}
	}
	return nil
}

func (a Inventory) suggestFabric(n Node, siblings func(int) string) *FabricSuggestion {
	if !a.CPU.Active || len(a.CPU.Panel) == 0 || n.Free2M < 256 {
		return nil
	}
	ports := 0
	for _, p := range a.Adapters {
		if p.Driver == "vfio-pci" && p.Reason == "" && p.NUMA != "" && p.NUMA != "-1" && "node"+p.NUMA == n.Name {
			ports++
		}
	}
	if ports < 2 {
		return nil
	}
	cpus := a.freeCores(n, siblings, 33)
	// Use a power of two for RSS. Keep the main thread separate and avoid
	// oversubscribing descriptor rings on a small hugepage pool.
	for count := 32; count > 0; count /= 2 {
		if len(cpus) <= count {
			continue
		}
		h := InlineHardware{Workers: cpus[1 : count+1], RXQueues: count, Descriptors: 1024}
		if count > 1 {
			h.RSS = "ip-tcp-udp"
		}
		if h.validateResources() != nil || h.minPages() > n.Free2M {
			continue
		}
		return &FabricSuggestion{Main: cpus[0], Workers: h.Workers, RX: h.RXQueues, TX: count, Descriptors: h.Descriptors, Buffers: h.buffers(), Pages: h.minPages(), RSS: h.RSS}
	}
	return nil
}

func (a Inventory) freeCores(n Node, siblings func(int) string, limit int) []int {
	used := slices.Clone(a.CPU.Panel)
	var cpus []int
	for _, id := range slices.Sorted(slices.Values(a.CPU.Workers)) {
		if id < 0 || id > 4095 || !containsCPU(n.CPUs, id) || a.CheckCPU(id) != nil {
			continue
		}
		group := siblings(id)
		if !containsCPU(group, id) || slices.ContainsFunc(used, func(v int) bool { return containsCPU(group, v) }) {
			continue
		}
		used = append(used, id)
		cpus = append(cpus, id)
		if len(cpus) == limit {
			break
		}
	}
	return cpus
}

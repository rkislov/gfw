package dataplane

import (
	"testing"

	"github.com/rkislov/gfw/internal/tuning"
)

func TestSuggestFabricNUMA(t *testing.T) {
	a := Inventory{CPU: tuning.CPUAllocation{Active: true, Panel: []int{0}, Workers: []int{9, 8, 7, 6, 5, 4, 3, 2, 1}}, Adapters: []Adapter{{PCI: "a", Driver: "vfio-pci", NUMA: "0"}, {PCI: "b", Driver: "vfio-pci", NUMA: "0"}}}
	n := Node{Name: "node0", CPUs: "0-7", Free2M: 256}
	sib := func(id int) string { return []string{"0,1", "0,1", "2,3", "2,3", "4,5", "4,5", "6,7", "6,7"}[id] }
	s := a.suggestFabric(n, sib)
	if s == nil || s.Main != 2 || s.RX != 2 || s.TX != 2 || s.Workers[0] != 4 || s.Workers[1] != 6 || s.RSS != "ip-tcp-udp" {
		t.Fatal(s)
	}
	n.Free2M = 255
	if a.suggestFabric(n, sib) != nil {
		t.Fatal("insufficient hugepages")
	}
	n.Free2M = 256
	a.Adapters[1].NUMA = "1"
	if a.suggestFabric(n, sib) != nil {
		t.Fatal("cross-NUMA")
	}
	a.Adapters[1].NUMA = "0"
	a.CPU.Active = false
	if a.suggestFabric(n, sib) != nil {
		t.Fatal("missing reserve")
	}
}

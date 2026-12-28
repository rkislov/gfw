package dataplane

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rkislov/gfw/internal/tuning"
)

func TestInventory(t *testing.T) {
	r := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(r, p)
		if e := os.MkdirAll(filepath.Dir(p), 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(s), 0644); e != nil {
			t.Fatal(e)
		}
	}
	write("proc/meminfo", "HugePages_Total: 128\nHugePages_Free: 25\nHugepagesize: 2048 kB")
	write("sys/devices/system/node/node0/cpulist", "0-3")
	write("sys/class/net/ens3/queues/rx-0/x", "")
	pci := "sys/devices/pci0000:00/0000:00:01.0"
	write(pci+"/sriov_totalvfs", "8")
	write(pci+"/virtio0/uevent", "")
	if e := os.Symlink(filepath.Join(r, pci, "virtio0"), filepath.Join(r, "sys/class/net/ens3/device")); e != nil {
		t.Fatal(e)
	}
	a := inventory(r, tuning.CPUAllocation{Panel: []int{2, 3}, Workers: []int{0, 1}})
	if len(a.Nodes) != 1 || a.Nodes[0].CPUs != "0-3" || len(a.Ports) != 1 || a.Ports[0].MaxVFs != 8 || a.Ports[0].RX != 1 || a.HugeFree != 25 || a.PageKB != 2048 || a.CheckCPU(2) == nil || a.CheckCPU(1) != nil || a.CheckCPU(9) == nil {
		t.Fatal(a)
	}
}

package dataplane

import (
	"os"
	"path/filepath"
	"strings"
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

func TestDedicatedPorts(t *testing.T) {
	r := t.TempDir()
	write := func(name, value string) {
		f := filepath.Join(r, name)
		if e := os.MkdirAll(filepath.Dir(f), 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(f, []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, file := range []string{"dev/vfio/vfio", "usr/bin/vpp", "usr/bin/vppctl", "usr/lib/vpp_plugins/dpdk_plugin.so"} {
		write(file, "")
	}
	write("proc/meminfo", "HugePages_Free: 10")
	pair := []string{"0000:01:00.0", "0000:02:00.0"}
	for i, id := range pair {
		dir := filepath.Join(r, "sys/bus/pci/devices", id)
		group := []string{"11", "12"}[i]
		write("dev/vfio/"+group, "")
		write("sys/bus/pci/devices/"+id+"/class", "0x020000")
		write("groups/"+group+"/devices/"+id, "")
		if e := os.Symlink(filepath.Join(r, "groups", group), dir+"/iommu_group"); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink("/drivers/vfio-pci", dir+"/driver"); e != nil {
			t.Fatal(e)
		}
	}
	check := func() Inventory { return inventory(r, tuning.CPUAllocation{}) }
	if e := check().CheckPCI(pair); e != nil {
		t.Fatal(e)
	}
	if check().CheckPCI([]string{pair[0], pair[0]}) == nil {
		t.Fatal("duplicate")
	}
	write("groups/12/devices/0000:02:00.1", "")
	if check().CheckPCI(pair) == nil {
		t.Fatal("shared group")
	}
	write("sys/class/net/eth1/queues/rx-0/x", "")
	if e := os.Symlink(filepath.Join(r, "sys/bus/pci/devices", pair[0]), filepath.Join(r, "sys/class/net/eth1/device")); e != nil {
		t.Fatal(e)
	}
	if check().Adapters[0].Reason != "Занят Linux · eth1" {
		t.Fatal("management port")
	}
}

func TestSensorQueues(t *testing.T) {
	a := Inventory{CPU: tuning.CPUAllocation{Panel: []int{3}, Workers: []int{0, 1, 2}}}
	y, err := a.SensorYAML(0, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"rx-descriptors: 1024", "tx-descriptors: 1024", "mempool-size: 8191", "iface=fastids", "no-pci:"} {
		if !strings.Contains(y, value) {
			t.Fatal(value)
		}
	}
	if _, err := a.SensorYAML(0, 1, 3); err == nil {
		t.Fatal("panel CPU")
	}
}

package tuning

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPanelAllocation(t *testing.T) {
	for _, tc := range []struct {
		allowed, siblings, panel, workers string
	}{
		{"0-7", "3,7", "3,7", "0-2,4-6"},
		{"1,3,7", "3,7", "3,7", "1"},
		{"2,6", "2,6", "6", "2"},
		{"0,4", "4", "4", "0"},
		{"1,33,65", "", "65", "1,33"},
		{"7", "3,7", "", "7"},
		{"", "", "", ""},
	} {
		a := splitCPUs(cpus(tc.allowed), cpus(tc.siblings))
		if !slices.Equal(a.Panel, cpus(tc.panel)) || !slices.Equal(a.Workers, cpus(tc.workers)) {
			t.Errorf("%+v => %+v", tc, a)
		}
	}
}

func TestWorkerAllocation(t *testing.T) {
	a := splitCPUs(cpus("0-7"), cpus("3,7"))
	for _, tc := range []struct {
		local, requested, want string
		index                  int
	}{
		{"0-3", "", "0-2", 0},
		{"0-3", "", "1,2,0", 1},
		{"3,7", "", "0-2,4-6", 0},
		{"0-3", "4,1-2", "4,1-2", 3},
	} {
		ids, err := workerCPUs(a, cpus(tc.local), tc.requested, tc.index)
		if err != nil || !slices.Equal(ids, cpus(tc.want)) {
			t.Fatal(tc, ids, err)
		}
		for _, n := range []int{1, 2, 6, 9} {
			for i := 0; i < n; i++ {
				if receiveMask(ids, i, n) == "0" {
					t.Fatal("empty receive mask", ids, i, n)
				}
			}
		}
	}
	for _, bad := range []string{"0-3", "7", "1,8", "0,0", "2,1-2", "0-8192", "oops", "3-2"} {
		if _, err := workerCPUs(a, nil, bad, 0); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if ids, _ := workerCPUs(splitCPUs([]int{5}, nil), nil, "", 0); len(ids) > 0 {
		t.Fatal(ids)
	}
	if receiveMask([]int{0, 2}, 3, 4) != "4" || receiveMask([]int{0, 2, 4}, 0, 2) != "11" {
		t.Fatal("RPS assignment")
	}
}

func TestAgentCPUInheritance(t *testing.T) {
	// Restrict only a subprocess. The caller and the rest of the test suite
	// keep their original affinity, just like the independently launched UI.
	if os.Getenv("GFW_TEST_CPU_CHILD") == "" {
		if len(allowedCPUs()) < 2 {
			t.Skip("requires two allowed CPUs")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgentCPUInheritance$")
		cmd.Env = append(os.Environ(), "GFW_TEST_CPU_CHILD=1")
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
		return
	}
	ReservePanelCPU()
	a := CurrentCPUs()
	if !a.Active || len(a.Panel) == 0 || len(a.Workers) == 0 {
		t.Fatal(a)
	}
	statuses, _ := filepath.Glob("/proc/self/task/*/status")
	if len(statuses) == 0 {
		t.Fatal("no thread affinity")
	}
	for _, p := range statuses {
		b := sys(p)
		if b == "" {
			continue
		} // a transient thread exited
		_, rest, ok := strings.Cut(b, "Cpus_allowed_list:")
		line, _, _ := strings.Cut(rest, "\n")
		if !ok || !slices.Equal(cpus(strings.TrimSpace(line)), a.Workers) {
			t.Fatal(p, line, a)
		}
	}
}

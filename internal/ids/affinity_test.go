package ids

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/tuning"
)

func TestIPSWorkerAllocation(t *testing.T) {
	a := tuning.CPUAllocation{Panel: []int{8, 9}, Workers: []int{1, 2, 4, 5, 6, 7, 8}}
	for _, invalid := range []string{"0,1", "3,4", "4,4", "4", "4,8", "4,9", "2,1024", "2,3-4", "1, 2", "1,", "-1,1", "1,2\n"} {
		if _, err := ipsCPUs(invalid, 0, 2, a); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	if cpus, err := ipsCPUs("", 0, 2, a); err != nil || len(cpus) != 0 || affinityYAML(cpus) != "" {
		t.Fatal("default changed", cpus, err)
	}
	for slot, want := range [][]int{{4, 5}, {6, 7}, {4, 5}} {
		cpus, err := ipsCPUs("4,5,6,7", slot, 2, a)
		if err != nil || !slices.Equal(cpus, want) {
			t.Fatal(slot, cpus, err)
		}
	}
	cpus, err := ipsCPUs("4,5,6,7", 1, 4, a)
	if err != nil || !slices.Equal(cpus, []int{4, 5, 6, 7}) {
		t.Fatal(cpus, err)
	}
	yaml := affinityYAML(cpus)
	if strings.Count(yaml, "cpu: [ 4, 5, 6, 7 ]") != 4 || !strings.Contains(yaml, "set-cpu-affinity: yes") ||
		!strings.Contains(yaml, "- worker-cpu-set:\n        cpu: [ 4, 5, 6, 7 ]\n        mode: \"exclusive\"") {
		t.Fatal(yaml)
	}
}

func TestVerifyIPSTasks(t *testing.T) {
	dir := t.TempDir()
	cpus := []int{4, 5}
	plan := QueuePlan{First: 44000, Count: 2}
	write := func(tid, name, cpu string) {
		t.Helper()
		base := filepath.Join(dir, tid)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "status"), []byte("Name:\t"+name+"\nCpus_allowed_list:\t"+cpu+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "1"), 0700); err != nil {
		t.Fatal(err)
	} // exited helper
	write("2", "Suricata-Main", "1-7")
	write("3", "W-NFQ#44001", "4")
	if err := verifyTasks(dir, cpus, plan); err == nil {
		t.Fatal("missing worker")
	}
	for _, bad := range []struct{ queue, mask string }{
		{"44000", "4"}, {"44000", "4-5"}, {"44000", "1,5"}, {"44000", "7"}, {"44002", "5"}, {"44001", "5"},
	} {
		write("4", "W-NFQ#"+bad.queue, bad.mask)
		if err := verifyTasks(dir, cpus, plan); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	write("4", "W-NFQ#44000", "5")
	if err := verifyTasks(dir, cpus, plan); err != nil {
		t.Fatal(err)
	}
	if err := verifyTasks(dir, cpus, QueuePlan{}); err != nil {
		t.Fatal(err)
	}
	// Suricata 7.0.3 truncates 44016..44019 to the same worker name.
	for i, tid := range []string{"3", "4", "5", "6"} {
		write(tid, "W-NFQ#4401", strconv.Itoa(i+4))
	}
	plan = QueuePlan{First: 44016, Count: 4}
	cpus = []int{4, 5, 6, 7}
	for _, p := range []QueuePlan{plan, {}} {
		if err := verifyTasks(dir, cpus, p); err != nil {
			t.Fatal(err)
		}
	}
	write("5", "W-NFQ#4402", "6")
	if err := verifyTasks(dir, cpus, plan); err == nil {
		t.Fatal("wrong prefix")
	}
	write("5", "W-NFQ#4401", "7")
	if err := verifyTasks(dir, cpus, plan); err == nil {
		t.Fatal("shared CPU")
	}
}

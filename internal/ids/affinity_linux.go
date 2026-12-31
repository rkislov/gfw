package ids

import (
	"fmt"
	"os"

	"github.com/rkislov/gfw/internal/tuning"
)

// IPSAffinityYAML generates an --include file for the isolated lab, whose
// cpuset is already restricted. The agent uses its own panel reservation.
func IPSAffinityYAML(slot int) (string, error) {
	cpus, err := ipsCPUs(os.Getenv("GFW_IPS_CPUS"), slot, IPSQueues(QueueNumber).Count, tuning.InheritedCPUs())
	if err != nil || len(cpus) == 0 {
		return "", err
	}
	return "%YAML 1.1\n---\n" + affinityYAML(cpus), nil
}

// VerifyIPSAffinity checks live NFQUEUE workers in a lab process. The
// agent additionally verifies exact queue IDs and ownership.
func VerifyIPSAffinity(pid, slot int) error {
	cpus, err := ipsCPUs(os.Getenv("GFW_IPS_CPUS"), slot, IPSQueues(QueueNumber).Count, tuning.InheritedCPUs())
	if err != nil {
		return err
	}
	return verifyTasks(fmt.Sprintf("/proc/%d/task", pid), cpus, QueuePlan{})
}

func (r *Runtime) workerCPUs(c Config) ([]int, error) {
	if !c.Inline() || os.Getenv("GFW_IPS_CPUS") == "" {
		return nil, nil
	}
	return ipsCPUs(os.Getenv("GFW_IPS_CPUS"), r.cpuSlot, IPSQueues(r.queueNumber()).Count, tuning.CurrentCPUs())
}

func (r *Runtime) nextSlot() int {
	used := make(map[int]bool)
	for _, worker := range r.workers {
		used[worker.cpuSlot] = true
	}
	for slot := 1; ; slot++ {
		if !used[slot] {
			return slot
		}
	}
}

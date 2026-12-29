package tuning

import "slices"

// CPUAllocation describes the agent's startup reservation. The web service
// keeps its original mask, so it may also use idle worker CPUs.
type CPUAllocation struct {
	Panel   []int  `json:"panel"`
	Workers []int  `json:"workers"`
	Active  bool   `json:"active"`
	Warning string `json:"warning,omitempty"`
}

func (a *CPUAllocation) CheckPanel() {
	allowed := allowedCPUs()
	for _, id := range a.Panel {
		if !slices.Contains(allowed, id) {
			a.Active = false
			a.Warning = "Резерв недоступен панели. Проверьте ограничения CPU для gfwd."
			return
		}
	}
}

// WorkerBudget counts the panel reservation only when the process has not
// already been pinned to the worker CPUs. Respect the runtime quota too.
func (a CPUAllocation) WorkerBudget(quota int) int {
	if a.Active {
		return max(1, min(quota, len(a.Workers)))
	}
	return max(1, quota-1)
}

// InheritedCPUs reports an already restricted affinity after audit exec.
func InheritedCPUs() CPUAllocation { return CPUAllocation{Workers: allowedCPUs()} }

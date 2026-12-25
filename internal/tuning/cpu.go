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

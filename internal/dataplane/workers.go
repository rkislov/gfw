package dataplane

import (
	"fmt"
	"strings"

	"github.com/rkislov/gfw/internal/tuning"
)

// WithWorkers keeps the entire panel reservation (including SMT siblings)
// outside both the main and packet-processing thread masks.
func (p InlinePlan) WithWorkers(cpu tuning.CPUAllocation, count int) (InlinePlan, error) {
	const base = "cpu { main-core 0 }"
	if !cpu.Active || len(cpu.Panel) == 0 || count < 1 || count > 32 || len(cpu.Workers) <= count || strings.Count(p.Startup, base) != 1 {
		return InlinePlan{}, fmt.Errorf("VPP требует резерв панели, отдельное основное ядро и 1–32 рабочих ядра")
	}
	seen := map[int]bool{}
	for _, cores := range [][]int{cpu.Panel, cpu.Workers[:count+1]} {
		for _, id := range cores {
			if id < 0 || id >= 1024 || seen[id] {
				return InlinePlan{}, fmt.Errorf("неверная привязка VPP к CPU %d", id)
			}
			seen[id] = true
		}
	}
	p.Startup = strings.Replace(p.Startup, base, fmt.Sprintf("cpu { main-core %d corelist-workers %s }", cpu.Workers[0], workerList(cpu.Workers[1:count+1])), 1)
	return p, nil
}

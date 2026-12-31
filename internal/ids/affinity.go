package ids

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/rkislov/gfw/internal/tuning"
)

// Each NFQUEUE process needs one distinct CPU per queue. The primary IPS
// has slot zero. Profiles rotate through the same list, sharing only when
// the explicit list has fewer CPUs than all active processes together.
func ipsCPUs(raw string, slot, count int, allowed tuning.CPUAllocation) ([]int, error) {
	if raw == "" {
		return nil, nil
	}
	if slot < 0 || slot > 12 || count < 1 || count > 4 {
		return nil, errors.New("некорректный номер профиля или число потоков IPS")
	}
	var cpus []int
	for value := range strings.SplitSeq(raw, ",") {
		id, err := strconv.Atoi(value)
		if err != nil || id < 1 || id >= 1024 || strconv.Itoa(id) != value || slices.Contains(cpus, id) {
			return nil, errors.New("GFW_IPS_CPUS требует уникальные номера CPU от 1 до 1023 через запятую")
		}
		if !slices.Contains(allowed.Workers, id) || slices.Contains(allowed.Panel, id) {
			return nil, fmt.Errorf("GFW_IPS_CPUS: CPU %d недоступен или зарезервирован для панели", id)
		}
		cpus = append(cpus, id)
	}
	if len(cpus) < count {
		return nil, fmt.Errorf("GFW_IPS_CPUS: для %d очередей нужны как минимум %d CPU", count, count)
	}
	workers := make([]int, count)
	for i := range workers {
		workers[i] = cpus[(slot*count+i)%len(cpus)]
	}
	return workers, nil
}

// Suricata 7's sequence syntax is also accepted by Suricata 8. Override
// all four sets explicitly, including the stock management binding to CPU 0.
func affinityYAML(cpus []int) string {
	if len(cpus) == 0 {
		return ""
	}
	ids := make([]string, len(cpus))
	for i, cpu := range cpus {
		ids[i] = strconv.Itoa(cpu)
	}
	list := strings.Join(ids, ", ")
	return fmt.Sprintf(`threading:
  set-cpu-affinity: yes
  cpu-affinity:
    - management-cpu-set:
        cpu: [ %s ]
    - receive-cpu-set:
        cpu: [ %s ]
    - verdict-cpu-set:
        cpu: [ %s ]
    - worker-cpu-set:
        cpu: [ %s ]
        mode: "exclusive"
`, list, list, list, list)
}

// Read the task name and the effective mask in the same proc record.
// NFQUEUE in workers mode names each capture thread W-NFQ#<queue>.
func workerBinding(raw string) (int, int, error) {
	var name, mask string
	for line := range strings.Lines(raw) {
		if v, ok := strings.CutPrefix(line, "Name:"); ok {
			name = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
			mask = strings.TrimSpace(v)
		}
	}
	number, ok := strings.CutPrefix(name, "W-NFQ#")
	if !ok {
		return -1, 0, nil
	}
	queue, err := strconv.Atoi(number)
	if err != nil || queue < 0 || queue > 65535 {
		return -1, 0, fmt.Errorf("неизвестный поток Suricata %q", name)
	}
	cpu, err := strconv.Atoi(mask)
	if err != nil || strconv.Itoa(cpu) != mask {
		return -1, 0, fmt.Errorf("Suricata %s: требуется один CPU, получена маска %q", name, mask)
	}
	return queue, cpu, nil
}

func verifyTasks(dir string, cpus []int, plan QueuePlan) error {
	if len(cpus) == 0 {
		return nil
	}
	tasks, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	used := make(map[int]bool)
	queues := make(map[int]bool)
	prefixes := make(map[int]int)
	for _, task := range tasks {
		raw, err := os.ReadFile(filepath.Join(dir, task.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // A transient helper exited. Require every worker below.
		}
		if err != nil {
			return err
		}
		queue, cpu, err := workerBinding(string(raw))
		if err != nil {
			return err
		}
		if queue < 0 {
			continue
		}
		if !slices.Contains(cpus, cpu) || used[cpu] {
			return fmt.Errorf("неверная привязка очереди IPS %d к CPU %d", queue, cpu)
		}
		used[cpu] = true
		// Suricata 7.0.3 formats only four queue digits in the thread
		// name. Several distinct workers can therefore have the same name.
		// The agent checks full queue numbers and peer IDs in queueGroup.
		if queue >= 1000 && queue <= 9999 {
			prefixes[queue]++
			continue
		}
		if queues[queue] || plan.Count > 0 && (queue < plan.First || queue >= plan.First+plan.Count) {
			return fmt.Errorf("неожиданная очередь IPS %d", queue)
		}
		queues[queue] = true
	}
	if len(used) != len(cpus) {
		return fmt.Errorf("проверено %d из %d потоков IPS", len(used), len(cpus))
	}
	for i := range plan.Count {
		queue := plan.First + i
		if !queues[queue] {
			if prefixes[queue/10] == 0 {
				return fmt.Errorf("не найден поток Suricata для очереди %d", queue)
			}
			prefixes[queue/10]--
		}
	}
	return nil
}

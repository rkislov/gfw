package tuning

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func allowedCPUs() []int {
	for _, line := range strings.Split(sys("/proc/self/status"), "\n") {
		if s, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
			return cpus(strings.TrimSpace(s))
		}
	}
	return nil
}

func splitCPUs(allowed, siblings []int) CPUAllocation {
	a := CPUAllocation{}
	if len(allowed) < 2 {
		a.Workers = slices.Clone(allowed)
		a.Warning = "Для отдельного резерва нужны хотя бы два доступных логических CPU."
		return a
	}
	last := allowed[len(allowed)-1]
	if !slices.Contains(siblings, last) {
		siblings = []int{last}
		a.Warning = "Топология SMT недоступна. Зарезервирован один логический CPU."
	}
	for _, cpu := range allowed {
		if slices.Contains(siblings, cpu) {
			a.Panel = append(a.Panel, cpu)
		} else {
			a.Workers = append(a.Workers, cpu)
		}
	}
	if len(a.Workers) == 0 {
		a.Panel = []int{last}
		a.Workers = slices.Clone(allowed[:len(allowed)-1])
		a.Warning = "Доступно одно физическое ядро. Панели выделен один из его логических CPU."
	}
	return a
}

func allocation(allowed []int) CPUAllocation {
	var siblings []int
	if len(allowed) > 1 {
		siblings = cpus(sys(fmt.Sprintf("/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", allowed[len(allowed)-1])))
	}
	return splitCPUs(allowed, siblings)
}

// Set once before the agent launches any workers or child processes.
var startup CPUAllocation

// ReservePanelCPU re-execs the agent on a restricted mask once. Affinity is
// per Linux thread. Exec makes all Go runtime threads inherit the same mask
// and lets Go size its scheduler normally, including any cgroup quotas.
func ReservePanelCPU() CPUAllocation {
	const marker = "_GFW_AGENT_INITIAL_CPUS"
	allowed := allowedCPUs()
	if initial, ok := os.LookupEnv(marker); ok {
		os.Unsetenv(marker)
		startup = allocation(cpus(initial))
		startup.Active = len(startup.Panel) > 0 && slices.Equal(allowed, startup.Workers)
		if !startup.Active {
			startup.Warning = "Не удалось подтвердить привязку агента к рабочим CPU."
		}
		return startup
	}
	startup = allocation(allowed)
	if len(startup.Panel) == 0 {
		return startup
	}
	set := unix.NewCPUSet(8192)
	for _, id := range startup.Workers {
		set.Set(id)
	}
	if set.Count() != len(startup.Workers) {
		startup.Warning = "Маска рабочих CPU выходит за пределы поддержки агента."
		return startup
	}
	initial := make([]string, len(allowed))
	for i, id := range allowed {
		initial[i] = strconv.Itoa(id)
	}
	env := append(os.Environ(), marker+"="+strings.Join(initial, ","))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original := unix.NewCPUSet(8192)
	err := unix.SchedGetaffinityDynamic(0, original)
	if err == nil {
		err = unix.SchedSetaffinityDynamic(0, set)
		if err == nil {
			err = unix.Exec("/proc/self/exe", os.Args, env)
			_ = unix.SchedSetaffinityDynamic(0, original)
		}
	}
	// Keep the watchdog and management path available on restricted systems.
	startup.Warning = fmt.Sprintf("Не удалось выделить CPU панели (%v).", err)
	return startup
}

func CurrentCPUs() CPUAllocation {
	a := startup
	allowed := allowedCPUs()
	if len(a.Workers) == 0 {
		a = allocation(allowed)
	}
	if a.Active && !slices.Equal(a.Workers, allowed) {
		a.Active = false
		a.Warning = "Доступные CPU изменились. Проверьте привязку и перезапустите агент."
	}
	a.Workers = slices.DeleteFunc(slices.Clone(a.Workers), func(id int) bool { return !slices.Contains(allowed, id) })
	return a
}

package tuning

import (
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/safchain/ethtool"
	"golang.org/x/sys/unix"
)

func sys(path string) string { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func bootID() string         { return sys("/proc/sys/kernel/random/boot_id") }
func sameLink(t *Trial) bool {
	n, e := net.InterfaceByName(t.Name)
	return e == nil && n.Index == t.Index && n.HardwareAddr.String() == t.MAC && t.Boot == bootID()
}

var queueKey = regexp.MustCompile(`^(rx-[0-9]+/rps_cpus|tx-[0-9]+/xps_cpus)$`)
var irqKey = regexp.MustCompile(`^irq/([0-9]+)$`)

func knobPath(n, k string) string {
	if queueKey.MatchString(k) {
		return filepath.Join("/sys/class/net", n, "queues", k)
	}
	if m := irqKey.FindStringSubmatch(k); len(m) > 0 {
		return "/proc/irq/" + m[1] + "/smp_affinity_list"
	}
	return ""
}
func mask(s string) string {
	s = strings.TrimLeft(strings.ReplaceAll(s, ",", ""), "0")
	if s == "" {
		return "0"
	}
	for i := len(s) - 8; i > 0; i -= 8 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
func readKnob(n, k string) (string, error) {
	if k == "rss" {
		return rss(n, "")
	}
	if path := knobPath(n, k); path != "" {
		v := sys(path)
		if v == "" {
			return "", errors.New("нет значения")
		}
		if queueKey.MatchString(k) {
			v = mask(v)
		}
		return v, nil
	}
	if k == "gro" {
		fs, err := features(n)
		if err != nil {
			return "", err
		}
		f, ok := fs["generic-receive-offload"]
		if !ok {
			return "", errors.New("нет сведений о GRO")
		}
		return strconv.Itoa(bit(f.Active)), nil
	}
	e, err := ethtool.NewEthtool()
	if err != nil {
		return "", err
	}
	defer e.Close()
	switch k {
	case "rx", "tx":
		v, err := e.GetRing(n)
		if k == "rx" {
			return fmt.Sprint(v.RxPending), err
		}
		return fmt.Sprint(v.TxPending), err
	case "rx-usecs":
		v, err := e.GetCoalesce(n)
		return fmt.Sprint(v.RxCoalesceUsecs), err

	}
	return "", errors.New("неизвестный параметр")
}
func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}
func writeKnob(n, k, value string) error {
	if k == "rss" {
		_, e := rss(n, value)
		return e
	}
	if path := knobPath(n, k); path != "" {
		if m := irqKey.FindStringSubmatch(k); len(m) > 0 {
			if !validVector(n, m[1]) {
				return errors.New("вектор IRQ больше не принадлежит очереди адаптера")
			}
		}
		return os.WriteFile(path, []byte(value+"\n"), 0)
	}
	e, err := ethtool.NewEthtool()
	if err != nil {
		return err
	}
	defer e.Close()
	u, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return err
	}
	switch k {
	case "rx", "tx":
		v, err := e.GetRing(n)
		if err != nil {
			return err
		}
		if k == "rx" {
			v.RxPending = uint32(u)
		} else {
			v.TxPending = uint32(u)
		}
		_, err = e.SetRing(n, v)
		return err
	case "rx-usecs":
		v, err := e.GetCoalesce(n)
		if err != nil {
			return err
		}
		v.RxCoalesceUsecs = uint32(u)
		_, err = e.SetCoalesce(n, v)
		return err
	case "gro":
		flag := "off"
		if u == 1 {
			flag = "on"
		}
		_, err := tool(n, "-K", "gro", flag)
		return err
	}
	return errors.New("неизвестный параметр")
}
func inventory(r Request, g Guard) ([]Adapter, error) {
	e, err := ethtool.NewEthtool()
	if err != nil {
		return nil, err
	}
	defer e.Close()
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	allocation := CurrentCPUs()
	aa := []Adapter{}
	for _, l := range links {
		n := l.Name
		if r.Name != "" && r.Name != n || l.Flags&net.FlagLoopback != 0 {
			continue
		}
		base := "/sys/class/net/" + n
		d, _ := e.DriverName(n)
		if _, err := os.Stat(base + "/device"); err != nil && d != "veth" {
			continue
		}
		a := Adapter{Name: n, Driver: d, MAC: l.HardwareAddr.String(), Index: l.Index, NUMA: sys(base + "/device/numa_node"), Counters: map[string]uint64{}}
		a.selectProfile(r, g)
		for _, k := range []string{"rx_packets", "tx_packets", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors"} {
			a.Counters[k], _ = strconv.ParseUint(sys(base+"/statistics/"+k), 10, 64)
		}
		rx, _ := filepath.Glob(base + "/queues/rx-*")
		tx, _ := filepath.Glob(base + "/queues/tx-*")
		a.RX = len(rx)
		a.TX = len(tx)
		safe := !slices.Contains(g.LAN, n)
		busy := slices.Contains(g.IDS, n) || slices.Contains(g.XDP, n)
		if !safe {
			a.Notes = append(a.Notes, "Защищённый LAN или его зависимость. Только просмотр.")
		}
		if busy {
			a.Notes = append(a.Notes, "Suricata или XDP активны. Кольца и GRO защищены.")
		}
		if v, err := e.GetRing(n); err == nil {
			for _, x := range []struct {
				k          string
				cur, limit uint32
			}{{"rx", v.RxPending, v.RxMaxPending}, {"tx", v.TxPending, v.TxMaxPending}} {
				if x.limit == 0 || x.cur == 0 {
					continue
				}
				want := x.cur
				switch a.Profile {
				case "25g":
					want = max(x.cur, min(x.limit, 4096))
				case "10g", "throughput", "xdp", "ids":
					want = max(x.cur, min(x.limit, 2048))
				case "1g", "vpn", "firewall":
					want = max(x.cur, min(x.limit, 1024))
				}
				if v, ok := r.Custom[x.k]; ok && (v < 64 || v > int(x.limit) || v > 4096) {
					return nil, fmt.Errorf("%s вне диапазона 64–%d", x.k, min(x.limit, 4096))
				}
				a.add(x.k, int(x.cur), int(want), safe && !busy, r)
			}
		}
		if v, err := e.GetCoalesce(n); err == nil {
			cur := int(v.RxCoalesceUsecs)
			want := cur
			switch a.Profile {
			case "10g":
				want = 16
			case "1g":
				want = 8
			case "25g", "throughput":
				want = 32
			case "latency":
				want = 2
			case "firewall", "vpn", "ids", "xdp":
				want = 8
			}
			if x, ok := r.Custom["rx-usecs"]; ok && (x < 0 || x > 256) {
				return nil, errors.New("rx-usecs вне диапазона 0–256")
			}
			a.add("rx-usecs", cur, want, safe && v.UseAdaptiveRxCoalesce == 0, r)
		}
		if fs, err := features(n); err == nil {
			if f, ok := fs["generic-receive-offload"]; ok {
				want := bit(f.Active)
				switch a.Profile {
				case "ids", "latency", "xdp":
					want = 0
				case "throughput", "vm", "vpn":
					want = 1
				}
				if v, ok := r.Custom["gro"]; ok && v != 0 && v != 1 {
					return nil, errors.New("GRO допускает 0 или 1")
				}
				a.add("gro", bit(f.Active), want, safe && !busy && !slices.Contains(g.Managed, n) && f.Writable, r)
			}
			for _, k := range []string{"generic-segmentation-offload", "tcp-segmentation-offload", "large-receive-offload", "receive-hashing", "tls-hw-tx-offload", "tls-hw-rx-offload"} {
				if f, ok := fs[k]; ok {
					a.add(k, bit(f.Active), bit(f.Active), false, Request{})
				}
			}
		}
		ids, err := workerCPUs(allocation, cpus(sys(base+"/device/local_cpulist")), r.CPUs, l.Index)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			a.Notes = append(a.Notes, "Распределение по CPU недоступно.")
			a.seal()
			aa = append(aa, a)
			continue
		}
		if ch, err := e.GetChannels(n); err == nil && ch.MaxCombined > 0 {
			a.Notes = append(a.Notes, fmt.Sprintf("RSS · совмещённые очереди %d из %d, ориентир %d", ch.CombinedCount, ch.MaxCombined, min(int(ch.MaxCombined), len(ids))))
		}
		if a.RX > 1 {
			if cur, e := rss(n, ""); e == nil {
				target := strconv.Itoa(min(a.RX, len(ids)))
				a.Changes = append(a.Changes, Change{"rss", cur, target, safe && !busy && r.Steering})
			} else {
				a.Notes = append(a.Notes, "Таблица RSS недоступна или настроена вручную.")
			}
		}
		if slices.Contains(g.XDP, n) || a.Profile == "xdp" {
			a.Notes = append(a.Notes, "XDP выполняется на приёмной очереди до RPS. Для активного XDP сохраняется текущая таблица RSS.")
		}
		a.steer(base, ids, r.Steering && safe)
		a.seal()
		aa = append(aa, a)
	}
	return aa, nil
}
func cpus(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		left, right, ok := strings.Cut(part, "-")
		lo, e := strconv.Atoi(left)
		if e != nil || lo < 0 {
			return nil
		}
		hi := lo
		if ok {
			hi, e = strconv.Atoi(right)
		}
		if e != nil || hi < lo || hi > 8191 || len(out)+hi-lo >= 8192 {
			return nil
		}
		for i := lo; i <= hi; i++ {
			out = append(out, i)
		}
	}
	return out
}
func queueMask(ids []int, num, total int) string {
	var bits big.Int
	for i, id := range ids {
		if i%total == num {
			bits.SetBit(&bits, id, 1)
		}
	}
	return mask(bits.Text(16))
}

// Prefer device-local CPUs and rotate the starting point by interface index
// so single-queue adapters don't always target the same worker.
func workerCPUs(a CPUAllocation, local []int, requested string, index int) ([]int, error) {
	if requested != "" {
		ids := cpus(requested)
		if len(ids) == 0 {
			return nil, errors.New("укажите CPU списком или диапазоном, например 0,2-3")
		}
		for i, id := range ids {
			if slices.Contains(a.Panel, id) {
				return nil, fmt.Errorf("CPU %d зарезервирован для панели", id)
			}
			if !slices.Contains(a.Workers, id) || slices.Contains(ids[:i], id) {
				return nil, fmt.Errorf("CPU %d недоступен или указан дважды", id)
			}
		}
		if len(a.Panel) == 0 {
			return nil, errors.New("нет отдельного рабочего CPU")
		}
		return ids, nil
	}
	if len(a.Panel) == 0 || len(a.Workers) == 0 {
		return nil, nil
	}
	var ids []int
	for _, id := range a.Workers {
		if slices.Contains(local, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		ids = slices.Clone(a.Workers)
	}
	offset := index % len(ids)
	return append(ids[offset:], ids[:offset]...), nil
}

func receiveMask(ids []int, num, total int) string {
	if total >= len(ids) {
		return queueMask(ids, num%len(ids), len(ids))
	}
	return queueMask(ids, num, total)
}
func (a *Adapter) steer(base string, ids []int, enable bool) {
	a.CPU = strings.Trim(fmt.Sprint(ids), "[]")
	add := func(key, target string, allow bool) {
		cur, e := readKnob(a.Name, key)
		if e != nil {
			return
		}
		writable := allow && unix.Access(knobPath(a.Name, key), unix.W_OK) == nil
		a.Changes = append(a.Changes, Change{key, cur, target, writable && enable})
	}
	for i := 0; i < a.RX; i++ {
		add(fmt.Sprintf("rx-%d/rps_cpus", i), receiveMask(ids, i, a.RX), true)
	}
	if a.TX > 1 {
		for i := 0; i < a.TX; i++ {
			add(fmt.Sprintf("tx-%d/xps_cpus", i), queueMask(ids, i, a.TX), true)
		}
	}
	// Only unambiguous per-device MSI-X data vectors are candidates.
	dir, virt := vectorDir(base)
	if dir == "" {
		return
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) == 0 {
		return
	}
	balancer := false
	procs, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, p := range procs {
		if sys(p) == "irqbalance" {
			balancer = true
			break
		}
	}
	if balancer {
		a.Notes = append(a.Notes, "Привязкой IRQ управляет irqbalance.")
	}
	mapped := 0
	for _, d := range entries {
		v := sys("/sys/kernel/irq/" + d.Name() + "/actions")
		queue, ok := vectorQueue(a.Name, virt, v, a.RX, a.TX)
		if !ok {
			continue
		}
		add("irq/"+d.Name(), strconv.Itoa(ids[queue%len(ids)]), !balancer)
		mapped++
	}
	if mapped > 0 {
		a.Notes = append(a.Notes, fmt.Sprintf("MSI-X · %d векторов. RX и TX одной очереди назначаются на один рабочий CPU по номеру очереди.", mapped))
	}
	if enable {
		a.Notes = append(a.Notes, "Расчёт исключает резерв панели. Недоступные для записи параметры остаются под управлением Linux.")
	}
}

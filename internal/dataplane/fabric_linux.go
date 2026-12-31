package dataplane

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

// Require an unconditional FORWARD audit before bringing up physical
// ports. No fallback to a permissive queue or to standalone VPP routing.
func strictHook(raw []byte) bool {
	count := 1
	if rawCPUs := os.Getenv("GFW_AUDIT_CPUS"); rawCPUs != "" {
		cpus, err := l7.AuditQueueCPUs(rawCPUs, os.Getenv("GFW_AUDIT_QUEUES_PER_CPU"))
		if err != nil {
			return false
		}
		count = len(cpus)
	}
	return strictHookCount(raw, count)
}
func strictHookCount(raw []byte, count int) bool {
	var data struct {
		NFTables []struct {
			Chain *struct {
				Name, Hook, Policy, Type string
				Prio                     int
			}
			Rule *struct {
				Chain string
				Expr  []map[string]json.RawMessage
			}
		}
	}
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	var chain, rule bool
	for _, obj := range data.NFTables {
		if c := obj.Chain; c != nil && c.Name == "packet_audit" {
			chain = c.Hook == "forward" && c.Policy == "drop" && c.Type == "filter" && c.Prio == -5
		}
		if r := obj.Rule; r != nil && r.Chain == "packet_audit" {
			if rule || len(r.Expr) != 2 || len(r.Expr[0]) != 1 || r.Expr[0]["counter"] == nil || len(r.Expr[1]) != 1 {
				return false
			}
			var q map[string]json.RawMessage
			if json.Unmarshal(r.Expr[1]["queue"], &q) != nil || len(q) != 1 {
				return false
			}
			if count == 1 {
				var num int
				if json.Unmarshal(q["num"], &num) != nil || num != l7.AuditQueue {
					return false
				}
			} else {
				var expr map[string]map[string]int
				if count < 2 || count > traffic.MaxPacketLanes || json.Unmarshal(q["num"], &expr) != nil || len(expr) != 1 {
					return false
				}
				h := expr["symhash"]
				if len(h) != 2 || h["mod"] != count || h["offset"] != l7.AuditQueue {
					return false
				}
			}
			rule = true
		}
	}
	return rule && chain
}

func fabricGuard(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	st, e := os.Lstat("/run/gfw-agent/vpp-audit/vpp.sock")
	if e != nil || st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("не запущен обработчик выходного аудита VPP")
	}
	data, e := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "chain", "inet", "gfw", "packet_audit").Output()
	if e != nil || !strictHook(data) {
		return fmt.Errorf("не подтверждена обязательная очередь аудита Linux FORWARD")
	}
	return nil
}

// VPP sees both directions after postrouting. The reverse of a translated
// tuple is generally not visible there. Do not start a second, incompatible
// state filter in front of an existing NAT policy.
func routedOnly(raw []byte) bool {
	var doc struct {
		NFTables []struct {
			Table *struct{ Name, Family string }
			Rule  *struct{ Expr []map[string]json.RawMessage }
		}
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	found := false
	for _, entry := range doc.NFTables {
		if t := entry.Table; t != nil && t.Name == "gfw" && t.Family == "inet" {
			found = true
		}
		if r := entry.Rule; r != nil {
			for _, expr := range r.Expr {
				for op := range expr {
					switch op {
					case "snat", "dnat", "masquerade", "redirect":
						return false
					}
				}
			}
		}
	}
	return found
}

func checkReturnMode(ctx context.Context, mode string) error {
	if mode == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "gfw").Output()
	if err != nil || !routedOnly(raw) {
		return fmt.Errorf("для режима «Только ответы» нужна таблица GFW без NAT. При трансляции выберите «По правилам МСЭ»")
	}
	return nil
}

// VPP must have exactly the requested input ACL on each interface.
func bound(interfaces, bindings string, step ACLStep) bool {
	index := ""
	for _, line := range strings.Split(interfaces, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == step.Side {
			index = f[1]
		}
	}
	if index == "" {
		return false
	}
	active := false
	for _, line := range strings.Split(bindings, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "sw_if_index ") {
			active = line == "sw_if_index "+index+":"
		}
		if active && strings.HasPrefix(line, "input acl(s):") {
			return line == "input acl(s): "+strconv.Itoa(step.Index)
		}
	}
	return false
}

func attachFabric(ctx context.Context, p Plan) error {
	if p.Ports != [2]string{"host-lanp", "host-wanp"} {
		if err := attachNativeACL(ctx, p); err != nil {
			return err
		}
	}
	return activateAudited(ctx, p)
}

func attachNativeACL(ctx context.Context, p Plan) error {
	for _, step := range p.Bindings {
		file, e := os.CreateTemp(Dir, "acl-*")
		if e != nil {
			return e
		}
		defer os.Remove(file.Name())
		_, e = file.WriteString(step.Create)
		closeErr := file.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		out, e := ctl(ctx, "exec "+file.Name())
		if e != nil || out != "" && out != fmt.Sprintf("ACL index:%d", step.Index) {
			return fmt.Errorf("VPP отклонил ACL %s: %.120s", step.Side, out)
		}
		out, e = ctl(ctx, fmt.Sprintf("show acl-plugin acl index %d", step.Index))
		if e != nil || !strings.HasPrefix(out, fmt.Sprintf("acl-index %d count %d ", step.Index, step.Count)) {
			return fmt.Errorf("длина ACL %s не совпала", step.Side)
		}
		if out, e = ctl(ctx, step.Attach); e != nil || out != "" {
			return fmt.Errorf("не удалось применить ACL %s", step.Side)
		}
	}
	ports, e := ctl(ctx, "show interface")
	if e != nil {
		return e
	}
	bindings, e := ctl(ctx, "show acl-plugin interface")
	if e != nil {
		return e
	}
	for _, step := range p.Bindings {
		if !bound(ports, bindings, step) {
			return fmt.Errorf("привязка ACL %s не подтверждена", step.Side)
		}
	}
	return nil
}

func activateAudited(ctx context.Context, p Plan) error {
	if p.Ports != [2]string{} && len(p.Bindings) != 2 {
		return fmt.Errorf("требуются обе выходные ACL")
	}
	if err := fabricGuard(ctx); err != nil {
		return err
	}
	for _, step := range p.Bindings {
		if step.image != nil {
			if err := loadModuleACL(ctx, []string{"lan", "wan"}[step.Index], step.image); err != nil {
				return err
			}
		}
	}
	expected := expectedModule(p)
	if len(p.l7) > 0 {
		if expected.l7 == "" || p.Ports != [2]string{"host-lanp", "host-wanp"} {
			return fmt.Errorf("VPP L7 требует обе выходные ACL AF_PACKET")
		}
		if err := loadModuleImage(ctx, Dir, "l7", p.l7, "gfw l7-load", expected.l7, ctl); err != nil {
			return err
		}
	}
	if p.ReturnOnly != "" {
		if err := checkReturnMode(ctx, p.ReturnOnly); err != nil {
			return err
		}
		if out, e := ctl(ctx, "gfw return-only "+p.ReturnOnly); e != nil || out != "GFW return "+p.ReturnOnly {
			return fmt.Errorf("VPP не включил проверку ответного трафика")
		}
	}
	if expected.async {
		if out, err := ctl(ctx, "gfw wal-async"); err != nil || out != "GFW WAL async" {
			return fmt.Errorf("не удалось включить асинхронный журнал VPP")
		}
	}
	if len(p.Bindings) == 2 {
		if err := checkModule(ctx, expected); err != nil {
			return err
		}
	}
	if p.RequireIPS {
		if err := checkIPSReady(ctx); err != nil {
			return err
		}
	}
	for _, cmd := range p.Activate {
		if out, e := ctl(ctx, cmd); e != nil || out != "" {
			return fmt.Errorf("ошибка включения порта %s", cmd)
		}
	}
	return nil
}

func checkModule(ctx context.Context, want moduleState) error {
	return want.check(ctx, ctl)
}

func loadModuleACL(ctx context.Context, side string, image []byte) error {
	if (side != "wan" && side != "lan") || len(image) < 8+entrySize {
		return fmt.Errorf("неверная сторона или ACL модуля GFW")
	}
	return loadModuleImage(ctx, Dir, side, image, "gfw policy "+side, fmt.Sprintf("GFW policy %s %d", side, imageCount(image)), ctl)
}

// A requested queue count in startup.conf does not prove that the PMD
// created these queues. Require one polling worker per queue on both NICs.
func verifyPlacement(raw string, workers int) error {
	return verifyQueues(raw, workers, workers)
}
func verifyQueues(raw string, workers, queues int) error {
	return verifyQueuePlan(raw, workers, queues, false)
}

func verifyQueuePlan(raw string, workers, queues int, rotate bool) error {
	return verifyRX(raw, workers, queues, rotate, false, false)
}

func verifyRX(raw string, workers, queues int, rotate, af, idle bool) error {
	if workers < 1 || workers > 32 || queues < workers || queues > 64 || queues%workers != 0 {
		return fmt.Errorf("неверное число рабочих потоков VPP")
	}
	seen := make(map[string]bool)
	headers := map[int]bool{}
	worker := -1
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Thread" {
			worker = -1
			if len(f) == 3 && strings.HasPrefix(f[2], "(vpp_wk_") && strings.HasSuffix(f[2], "):") {
				n, e := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(f[2], "(vpp_wk_"), "):"))
				if e == nil {
					if n < 0 || n >= workers || headers[n] || f[1] != strconv.Itoa(n+1) || f[2] != "(vpp_wk_"+strconv.Itoa(n)+"):" {
						return fmt.Errorf("неверная нумерация потоков RX")
					}
					headers[n] = true
					worker = n
				}
			}
			continue
		}
		if af {
			if len(f) < 2 || f[1] != "queue" {
				continue
			}
			idx := slices.Index(afNames[:], strings.TrimPrefix(f[0], "host-"))
			mode := "(interrupt)"
			if idle {
				mode = "(polling)"
			}
			if idx < 0 || f[0] != "host-"+afNames[idx] || len(f) != 4 || f[2] != "0" || f[3] != mode || worker != idx%workers || seen[f[0]] {
				return fmt.Errorf("неверная очередь AF_PACKET %s", f[0])
			}
			seen[f[0]] = true
			continue
		}
		if f[0] == "host-fast0" || f[0] == "host-fast1" {
			side := int(f[0][len("host-fast")] - '0')
			if len(f) != 4 || f[1] != "queue" || f[2] != "0" || worker != side%workers || seen[f[0]] {
				return fmt.Errorf("неверная очередь выхода %s", f[0])
			}
			seen[f[0]] = true
			continue
		}
		if f[0] != "gfw0" && f[0] != "gfw1" {
			continue
		}
		if len(f) != 4 || f[1] != "queue" || f[3] != "(polling)" {
			return fmt.Errorf("неизвестный режим RX %s", f[0])
		}
		n, e := strconv.Atoi(f[2])
		key := fmt.Sprintf("%s/%d", f[0], n)
		offset := 0
		if rotate && f[0] == "gfw1" {
			offset = 1
		}
		if e != nil || n < 0 || n >= queues || (n+offset)%workers != worker || seen[key] {
			return fmt.Errorf("некорректная привязка RX %s", key)
		}
		seen[key] = true
	}
	expected := 2*queues + 2
	if af {
		expected = len(afNames)
	}
	if len(seen) != expected {
		return fmt.Errorf("подтверждено %d из %d очередей транзита", len(seen), expected)
	}
	return nil
}

func checkPlacement(ctx context.Context, c Config) error {
	raw, err := ctl(ctx, "show interface rx-placement")
	if err != nil {
		return err
	}
	if err := verifyRX(raw, len(c.Inline.Workers), c.Inline.queues(), c.Inline.RotateWAN, c.Engine == afInline, c.Inline.AFPacketIdle); err != nil {
		return err
	}
	threads, err := ctl(ctx, "show threads")
	if err != nil {
		return err
	}
	return verifyPins(threads, c.CPU, c.Inline.Workers, os.ReadFile)
}

// Compare live Linux CPU masks with the reserved plan, not just VPP's
// configured lcore numbers. A cpuset change can invalidate a running plan.
func verifyPins(threads string, main int, workers []int, read func(string) ([]byte, error)) error {
	workers = slices.Sorted(slices.Values(workers))
	pending := map[int]bool{}
	for _, cpu := range workers {
		if cpu == main || pending[cpu] {
			return fmt.Errorf("CPU %d назначен дважды", cpu)
		}
		pending[cpu] = true
	}
	seen := map[string]bool{}
	tids := map[int]bool{}
	for _, line := range strings.Split(threads, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name := f[1]
		expectedCPU := main
		index := 2
		if strings.HasPrefix(name, "vpp_wk_") {
			index = 3
			i, e := strconv.Atoi(strings.TrimPrefix(name, "vpp_wk_"))
			if e != nil || i < 0 || i >= len(workers) || f[0] != strconv.Itoa(i+1) || name != "vpp_wk_"+strconv.Itoa(i) {
				return fmt.Errorf("неожиданный поток %s", name)
			}
			expectedCPU = workers[i]
		} else if name != "vpp_main" {
			continue
		}
		if name == "vpp_main" && f[0] != "0" || seen[name] || len(f) <= index {
			return fmt.Errorf("неоднозначный поток VPP %s", name)
		}
		seen[name] = true
		tid, err := strconv.Atoi(f[index])
		if err != nil || tid <= 0 || tids[tid] {
			return fmt.Errorf("неверный TID %s", name)
		}
		tids[tid] = true
		raw, err := read(fmt.Sprintf("/proc/%d/status", tid))
		if err != nil {
			return err
		}
		mask := ""
		for _, field := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(field, "Cpus_allowed_list:"); ok {
				mask = strings.TrimSpace(v)
			}
		}
		cpu, err := strconv.Atoi(mask)
		if err != nil || cpu != expectedCPU {
			return fmt.Errorf("привязка %s к CPU %q нарушает план VPP", name, mask)
		}
		delete(pending, cpu)
	}
	if !seen["vpp_main"] || len(pending) != 0 {
		return fmt.Errorf("не подтверждены все потоки VPP")
	}
	return nil
}

package dataplane

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// A profile is a template entry, not proof that the corresponding Suricata
// instance should be running. Interface queues are always active.
type ipsQueue struct{ first, count int }
type ipsLayout struct {
	profiles  map[int]ipsQueue
	monitored bool
}

func parseIPSQueue(raw json.RawMessage) (ipsQueue, int, bool) {
	var statement map[string]json.RawMessage
	if json.Unmarshal(raw, &statement) != nil || len(statement) != 1 {
		return ipsQueue{}, 0, false
	}
	num := statement["num"]
	var first int
	if json.Unmarshal(num, &first) == nil {
		if first == 43013 {
			return ipsQueue{first, 1}, 0, true
		}
		if first >= 43102 && first <= 43112 {
			return ipsQueue{first, 1}, first - 43100, true
		}
		return ipsQueue{}, 0, false
	}
	var hash map[string]map[string]int
	if json.Unmarshal(num, &hash) != nil || len(hash) != 1 || len(hash["symhash"]) != 2 {
		return ipsQueue{}, 0, false
	}
	first = hash["symhash"]["offset"]
	n := hash["symhash"]["mod"]
	id := (first - 44000) / 4
	ok := first >= 44000 && first <= 44048 && first%4 == 0 && id != 1 && n >= 2 && n <= 4
	return ipsQueue{first, n}, id, ok
}

func labelBits(v any) (uint64, bool) {
	obj, ok := v.(map[string]any)
	list, has := obj["|"].([]any)
	if !ok || !has || len(obj) != 1 {
		return 0, false
	}
	var mask uint64
	for _, b := range list {
		bit, ok := b.(float64)
		if !ok || bit < 0 || bit > 63 || float64(int(bit)) != bit {
			return 0, false
		}
		mask |= 1 << int(bit)
	}
	return mask, true
}

func ipsSelector(raw json.RawMessage) string {
	var m struct {
		Op    string
		Left  map[string]any
		Right any
	}
	if json.Unmarshal(raw, &m) != nil || len(m.Left) != 1 {
		return ""
	}
	if meta, ok := m.Left["meta"].(map[string]any); ok && len(meta) == 1 && m.Right == "@monitored" {
		if key, ok := meta["key"].(string); ok {
			if m.Op == "in" {
				return key + "=="
			}
			return key + m.Op
		}
	}
	op, ok := m.Left["&"].([]any)
	if m.Op != "==" || !ok || len(op) != 2 {
		return ""
	}
	left, _ := op[0].(map[string]any)
	ct, _ := left["ct"].(map[string]any)
	mask, valid := labelBits(op[1])
	tag, ok := labelBits(m.Right)
	if !ok || !valid || len(left) != 1 || len(ct) != 1 || ct["key"] != "label" || mask != 0xffff000000000000 || tag & ^mask != 0 {
		return ""
	}
	return strconv.Itoa(int(tag>>48) - 0x4750)
}

// Match the labelled dispatch used by GFW or a single unconditional
// queue. No bypass flag, extra verdict or unknown expression is accepted.
func parseIPSLayout(raw []byte) (ipsLayout, error) {
	var doc struct {
		NFTables []struct {
			Chain *struct {
				Family, Table, Name, Type, Hook, Policy string
				Prio                                    int
			}
			Rule *struct {
				Family, Table, Chain string
				Expr                 []map[string]json.RawMessage
			}
		}
	}
	out := ipsLayout{profiles: map[int]ipsQueue{}}
	bad := fmt.Errorf("не подтверждена строгая цепочка IPS inet gfw_ips inspect")
	if json.Unmarshal(raw, &doc) != nil {
		return out, bad
	}
	var chain, in, outbound, skip, unconditional, defaultAccept bool
	for _, item := range doc.NFTables {
		if c := item.Chain; c != nil {
			if chain || c.Family != "inet" || c.Table != "gfw_ips" || c.Name != "inspect" || c.Type != "filter" || c.Hook != "forward" || c.Prio != 10 || (c.Policy != "accept" && c.Policy != "drop") {
				return out, bad
			}
			chain = true
			defaultAccept = c.Policy == "accept"
		}
		r := item.Rule
		if r == nil {
			continue
		}
		if !chain || unconditional || r.Family != "inet" || r.Table != "gfw_ips" || r.Chain != "inspect" || len(r.Expr) == 0 {
			return out, bad
		}
		for _, e := range r.Expr {
			if len(e) != 1 {
				return out, bad
			}
		}
		last := len(r.Expr) - 1
		conditions := r.Expr[:last]
		if last > 0 && conditions[last-1]["counter"] != nil {
			conditions = conditions[:last-1]
		}
		selector := ""
		for _, expr := range conditions {
			field := ipsSelector(expr["match"])
			if field == "" {
				return out, bad
			}
			selector += field
		}
		if selector == "1" && len(conditions) == 1 && r.Expr[last]["return"] != nil && !skip && !in {
			skip = true
			continue
		}
		q, id, ok := parseIPSQueue(r.Expr[last]["queue"])
		if !ok {
			return out, bad
		}
		switch {
		case len(conditions) == 0 && len(out.profiles) == 0 && !skip:
			unconditional = true
		case id > 1 && selector == strconv.Itoa(id) && len(conditions) == 1 && !in:
		case id == 0 && selector == "iifname==" && len(conditions) == 1 && !in:
			in = true
		case id == 0 && selector == "iifname!=oifname==" && len(conditions) == 2 && in && !outbound:
			outbound = true
		default:
			return out, bad
		}
		if prev, exists := out.profiles[id]; exists && (id != 0 || prev != q) {
			return out, bad
		}
		out.profiles[id] = q
	}
	// A partial label dispatch is safe only when unmatched traffic is
	// dropped. GFW's accept policy requires the interface fallback pair.
	if len(out.profiles) == 0 || in != outbound || !in && (skip || defaultAccept && !unconditional) {
		return out, bad
	}
	out.monitored = in
	return out, nil
}

// GFW emits an audited reply rule per enabled FORWARD accept, including
// scheduled and expanded rules. The upper 16 bits select the IPS profile.
func activeIPSProfiles(raw string) (map[int]bool, error) {
	active := map[int]bool{0: true}
	bad := fmt.Errorf("не удалось определить активные профили IPS из правил FORWARD")
	var body bool
	for line := range strings.Lines(raw) {
		if strings.TrimSpace(line) == "chain forward {" {
			body = true
		}
		line, _, _ = strings.Cut(line, " comment ")
		if !strings.Contains(line, "ct direction ") || !strings.Contains(line, "ct label & ") || !strings.Contains(line, " accept") || strings.Contains(line, "ct label set ") {
			continue
		}
		_, match, _ := strings.Cut(line, "ct label & ")
		_, value, ok := strings.Cut(match, " == ")
		if !ok {
			return nil, bad
		}
		value = strings.TrimLeft(value, "(")
		var bits uint64
		for {
			s, rest, _ := strings.Cut(value, " ")
			pos, err := strconv.ParseUint(strings.TrimSuffix(s, ")"), 10, 6)
			if err != nil {
				return nil, bad
			}
			bits |= 1 << pos
			value, ok = strings.CutPrefix(rest, "| ")
			if !ok {
				break
			}
		}
		label := int(bits >> 48)
		switch {
		case label >= 0x4751 && label <= 0x475c:
			active[label-0x4750] = true
		case label != 0x4746 && label != 0x4748:
			return nil, bad
		}
	}
	if !body {
		return nil, bad
	}
	return active, nil
}

func (layout ipsLayout) bind(forward string) error {
	if !layout.monitored {
		return nil
	}
	active, err := activeIPSProfiles(forward)
	if err != nil {
		return err
	}
	for id := range active {
		if _, ok := layout.profiles[id]; !ok && id != 1 {
			return fmt.Errorf("нет очереди активного профиля IPS %d", id)
		}
	}
	for id := range layout.profiles {
		if !active[id] {
			delete(layout.profiles, id)
		}
	}
	return nil
}

func (layout ipsLayout) ready(raw string) error {
	listeners := map[int]bool{}
	for line := range strings.Lines(raw) {
		fields := strings.Fields(line)
		if len(fields) != 9 {
			continue
		}
		id, e := strconv.Atoi(fields[0])
		peer, e2 := strconv.ParseUint(fields[1], 10, 32)
		if e != nil || e2 != nil || peer == 0 || fields[3] != "2" {
			continue
		}
		if listeners[id] {
			return fmt.Errorf("повторная запись очереди %d", id)
		}
		listeners[id] = true
	}
	for _, q := range layout.profiles {
		for queue := q.first; queue < q.first+q.count; queue++ {
			if !listeners[queue] {
				return fmt.Errorf("нет слушателя IPS для NFQUEUE %d", queue)
			}
		}
	}
	return nil
}

package agent

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Only accept the one-line rule syntax emitted by CompileManaged and
// nft -s. If a set, base chain, priority or policy differs, this is a
// structural change and cannot be expressed as a rule-only transaction.
var auditChainName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Only per-rule counters may change. Audit and loss counters stay live.
var auditHitCounter = regexp.MustCompile(`^counter (hit_[0-9a-f]{16}) \{ \}$`)

type auditLayout struct {
	counters map[string]bool
	skeleton string
	bodies   map[string][]string
	names    []string
}

func splitAuditTable(table string) (auditLayout, bool) {
	var outline strings.Builder
	a := auditLayout{counters: make(map[string]bool), bodies: make(map[string][]string)}
	var name string
	if !strings.Contains(table, "table inet gfw {") || strings.Contains(table, "gfw_tmp") || strings.Contains(table, "portal_") {
		return a, false
	}
	for line := range strings.SplitSeq(table, "\n") {
		trimmed := strings.TrimSpace(line)
		if name == "" {
			if hit := auditHitCounter.FindStringSubmatch(trimmed); hit != nil {
				if a.counters[hit[1]] {
					return a, false
				}
				a.counters[hit[1]] = true
				continue
			}
			if strings.HasPrefix(trimmed, "chain ") {
				f := strings.Fields(trimmed)
				if len(f) != 3 || f[2] != "{" || !auditChainName.MatchString(f[1]) {
					return a, false
				}
				name = f[1]
				if _, ok := a.bodies[name]; ok {
					return a, false
				}
				a.names = append(a.names, name)
				a.bodies[name] = nil
			}
		} else if trimmed == "}" {
			name = ""
		} else if !strings.HasPrefix(trimmed, "type ") {
			if trimmed == "" {
				continue
			}
			if strings.ContainsAny(trimmed, ";\\") || strings.Count(trimmed, "{") != strings.Count(trimmed, "}") || strings.HasPrefix(trimmed, "chain ") {
				return a, false
			}
			a.bodies[name] = append(a.bodies[name], trimmed)
			continue
		}
		outline.WriteString(line)
		outline.WriteByte('\n')
	}
	a.skeleton = outline.String()
	return a, name == "" && len(a.bodies["packet_audit"]) == 1 && queueWidth(a.bodies["packet_audit"][0]) > 0
}

func auditRuleUpdate(from, to string) (string, bool) {
	old, ok := splitAuditTable(from)
	if !ok {
		return "", false
	}
	next, ok := splitAuditTable(to)
	if !ok || old.skeleton != next.skeleton {
		return "", false
	}
	var batch strings.Builder
	for _, id := range slices.Sorted(maps.Keys(next.counters)) {
		if !old.counters[id] {
			batch.WriteString("add counter inet gfw " + id + "\n")
		}
	}
	for _, name := range next.names {
		if strings.Join(old.bodies[name], "\n") == strings.Join(next.bodies[name], "\n") {
			continue
		}
		// Removing a base hook can invalidate queued verdicts. Flush only the
		// changed rules. All commands go through a single nft transaction.
		batch.WriteString("flush chain inet gfw " + name + "\n")
		for _, rule := range next.bodies[name] {
			batch.WriteString("add rule inet gfw " + name + " " + rule + "\n")
		}
	}
	// Release a removed counter only after its last reference is gone.
	for _, id := range slices.Sorted(maps.Keys(old.counters)) {
		if !next.counters[id] {
			batch.WriteString("delete counter inet gfw " + id + "\n")
		}
	}
	return batch.String(), true
}

// The live readback and compiled representation are not interchangeable.
// Use the latter only when both hashes still match the confirmed revision.
func (m *Manager) updateAuditRules(to Snapshot, check bool) (bool, error) {
	n, ok := m.backend.(NFT)
	if !ok || n.ips || n.flow || !to.Exists || !strings.Contains(to.Rules, "chain packet_audit {") || len(m.bans.Active) > 0 {
		return false, nil
	}
	live, err := n.Snapshot()
	if err != nil {
		return true, err
	}
	if !live.Exists {
		return false, nil
	}
	from := live.Rules
	if t := m.j.Confirmed; t != nil && m.j.ConfirmedReadback != "" && tableReadback(*t, live) == m.j.ConfirmedReadback && strings.HasPrefix(to.Rules, "# Generated GFW table;") {
		from = t.Rules
	}
	batch, ok := auditRuleUpdate(from, to.Rules)
	if !ok || batch == "" {
		return ok, nil
	}
	if check {
		_, err = n.run(batch, "-c", "-f", "-")
	} else {
		_, err = n.run(batch, "-f", "-")
	}
	return true, err
}

func (m *Manager) checkFirewall(s Snapshot) error {
	if err := m.checkAuditWidth(s); err != nil {
		return err
	}
	if handled, err := m.updateAuditRules(s, true); handled {
		return err
	}
	return m.backend.Check(s)
}

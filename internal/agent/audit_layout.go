package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/traffic"
)

// Accept only the explicit, non-bypass queue forms produced by GFW.
var auditFanout = regexp.MustCompile(`^counter queue to (?:symhash mod ([2-8]) offset )?43150$`)

func queueWidth(rule string) int {
	m := auditFanout.FindStringSubmatch(strings.TrimSpace(rule))
	if m == nil {
		return 0
	}
	if m[1] == "" {
		return 1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func liveAuditWidth(table string) int {
	inHook := false
	for line := range strings.SplitSeq(table, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "chain packet_audit {" {
			inHook = true
			continue
		}
		if !inHook {
			continue
		}
		if trimmed == "}" {
			break
		}
		if n := queueWidth(trimmed); n > 0 {
			return n
		}
	}
	return 0
}

// A saved policy may be wider than the service started after a reboot.
// Never restore a table which would route a fraction of traffic to unbound
// queue IDs, including on rollback.
func (m *Manager) checkAuditWidth(s Snapshot) error {
	if !s.Exists || !strings.Contains(s.Rules, "symhash") {
		return nil
	}
	n := liveAuditWidth(s.Rules)
	if n < 2 {
		return nil
	}
	stats := m.auditState().Audit
	if !stats.Ready || stats.Queues < n || stats.Queues > traffic.MaxPacketLanes {
		return fmt.Errorf("для политики требуется %d активных очередей аудита, проверьте GFW_AUDIT_CPUS", n)
	}
	return nil
}

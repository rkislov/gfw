package policy

import (
	"fmt"
	"strings"
)

// Each accept carries its own generation-bound conntrack label. Keep the
// inspection profile bits, and re-check time and portal membership on replies.
func auditReplies(b *strings.Builder, c Config, tag string, rev *int64) {
	emit := func(r Rule) {
		match := "ct direction reply ct state { established, related } ct label & " + labelMask(0, 63) + " == " + labelValue(scheduleTag(tag, r))
		if r.Schedule != nil {
			match += " " + scheduleGuard(r)
		}
		if r.AccessGroup != "" {
			family := "ip"
			if r.Family == "ipv6" {
				family = "ip6"
			}
			match += " " + family + " daddr @" + AccessSet(r)
		}
		if rev != nil {
			match = logRule(match, *rev, "forward", "reply", r.ID)
		}
		fmt.Fprintf(b, "    %s counter accept comment %q\n", match, "gfw:audited-reply:"+r.ID)
	}
	for _, r := range c.Rules {
		if r.Enabled && r.Chain == "forward" && r.Action == "accept" {
			emit(r)
		}
	}
	for _, n := range c.NAT {
		if n.Enabled && n.Type == "dnat" && n.AllowForward {
			emit(Rule{ID: "@nat-" + n.ID})
		}
	}
}

// Emit the log and the early drop in the same nft rule. A separate match
// could change while a timed set or an access grant expires.
func (c Config) auditDrop(match string, revision *int64, chain, id string) string {
	if c.PacketAudit && revision != nil && chain == "forward" {
		return logRule(match, *revision, chain, "drop", id)
	}
	return match
}

// The temporary mark is scoped strictly between FORWARD -6 and +6.
// Allocate a disjoint range per known route and restore it after L7, before
// IPS and postrouting. The administrator must reserve 0xa0000000/4.
// Keep the unconditional queue in its own fail-closed base chain.
func emitAuditHooks(b *strings.Builder, c Config, revision *int64) {
	// NFQUEUE can split a GSO packet. Count packets again after reinjection
	// and before the filter so that both counters share a policy lifetime.
	fmt.Fprintln(b, `  counter gfw_audit_reinjected { }
  chain audit_reinjected {
    type filter hook forward priority -4; policy accept;
    counter name "gfw_audit_reinjected"
  }`)
	var restore strings.Builder
	for _, hook := range []string{"input", "output", "forward"} {
		fmt.Fprintf(b, "  counter gfw_audit_%s { }\n  chain audit_%s_seen {\n    type filter hook %s priority -6; policy accept;\n    counter name \"gfw_audit_%s\"\n", hook, hook, hook, hook)
		// Do not log connections initiated by the gateway (notably the
		// ClickHouse export itself). Never queue management traffic.
		if c.AuditLocal && revision != nil && hook != "forward" {
			match := `iifname != "lo" ct direction original`
			if hook == "output" {
				match = `oifname != "lo" ct direction reply`
			}
			fmt.Fprintln(b, "   ", logRule(match, *revision, hook, "observed", "@local"))
		}
		if hook == "forward" && c.AuditTickets {
			marks := []uint32{0}
			seen := map[uint32]bool{}
			for _, rule := range c.Rules {
				if rule.Enabled && rule.Gateway != "" {
					mark := GatewayMark(rule.Gateway)
					if !seen[mark] {
						marks = append(marks, mark)
						seen[mark] = true
					}
				}
			}
			// Reserve the lower half for packets which entered unmarked.
			// nDPI may replace only those with a QoS or SD-WAN mark.
			width := uint32(1<<27) / uint32(max(1, len(marks)-1))
			for i, mark := range marks {
				start, size := uint32(0xa0000000), uint32(1<<27)
				if i > 0 {
					start, size = 0xa8000000+uint32(i-1)*width, width
				}
				fmt.Fprintf(b, "    meta mark 0x%08x meta mark set numgen inc mod %d offset %d return\n", mark, size, start)
				fmt.Fprintf(&restore, "    meta mark %d-%d meta mark set 0x%08x return\n", start, start+size-1, mark)
			}
		}
		b.WriteString("  }\n")
	}
	if c.AuditTickets {
		b.WriteString("  chain audit_mark_restore {\n    type filter hook forward priority 6; policy accept;\n")
		b.WriteString(restore.String())
		b.WriteString("  }\n")
	}
}

// A block can only be skipped when every rule requires a transport port
// outside the packet's range. A jump (not goto) preserves fall-through,
// first-match order, rule counters, schedules and per-rule NFLOG records.
func auditPortBlocks(b *strings.Builder, c Config, tag string, revision *int64) map[int]int {
	if !c.PacketAudit {
		return nil
	}
	blocks := map[int]int{}
	for i := 0; i < len(c.Rules); {
		r := c.Rules[i]
		eligible := func(p Rule) bool {
			return p.Enabled && p.Chain == "forward" && p.Protocol == r.Protocol && p.Service == "" && p.DestinationPort != 0 && p.Action == "drop" && p.Limits == nil
		}
		if (r.Protocol != "tcp" && r.Protocol != "udp") || !eligible(r) {
			i++
			continue
		}
		end := i + 1
		for end < len(c.Rules) && end-i < 128 && eligible(c.Rules[end]) && c.Rules[end].DestinationPort == r.DestinationPort+end-i {
			end++
		}
		if end-i >= 16 {
			blocks[i] = end
			fmt.Fprintf(b, "  chain audit_ports_%d {\n", i)
			for _, p := range c.Rules[i:end] {
				for _, line := range ruleLines(c, p, tag, revision) {
					fmt.Fprintf(b, "    %s\n", line)
				}
			}
			b.WriteString("  }\n")
		}
		i = end
	}
	return blocks
}

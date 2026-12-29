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

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

func symbol(kind, id string) string {
	sum := sha256.Sum256([]byte(id))
	return kind + "_" + hex.EncodeToString(sum[:8])
}

// RuleCounterName is shared by all terminal matches of a single rule.
func RuleCounterName(id string) string { return symbol("hit", id) }

func generation(c Config, s *Safety) string {
	// Organizing the table must not invalidate existing conntrack labels.
	for i, r := range c.Rules {
		if len(r.Groups) > 0 || r.Separator != "" {
			c.Rules = append([]Rule(nil), c.Rules...)
			for j := i; j < len(c.Rules); j++ {
				c.Rules[j].Groups = nil
				c.Rules[j].Separator = ""
			}
			break
		}
	}
	raw, _ := json.Marshal(struct {
		Config Config
		Safety *Safety
	}{c, s})
	sum := sha256.Sum256(raw)
	return "0x4746" + hex.EncodeToString(sum[:6])
}
func labelMask(first, last int) string {
	xs := []string{}
	for i := first; i <= last; i++ {
		xs = append(xs, strconv.Itoa(i))
	}
	return "(" + strings.Join(xs, " | ") + ")"
}
func labelValue(tag string) string {
	v, _ := strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 64)
	xs := []string{}
	for i := 0; i < 64; i++ {
		if v&(uint64(1)<<i) != 0 {
			xs = append(xs, strconv.Itoa(i))
		}
	}
	return "(" + strings.Join(xs, " | ") + ")"
}
func stamp(tag string) string {
	return "ct label set (ct label & " + labelMask(64, 127) + ") | " + labelValue(tag)
}

func mergedPrefixes(g AddressGroup) []netip.Prefix {
	size := len(g.Networks)
	for _, src := range g.Sources {
		size += src.Count
	}
	xs := make([]netip.Prefix, 0, min(size, MaxPackedCount))
	for _, n := range g.Networks {
		p, _ := netip.ParsePrefix(n)
		xs = append(xs, p)
	}
	for _, src := range g.Sources {
		_ = src.visit(g.Family, func(p netip.Prefix) bool { xs = append(xs, p); return true })
	}
	// Sorting by start address, widest prefix first, makes all subnets of
	// the last retained prefix contiguous, even for large subscription lists.
	slices.SortFunc(xs, func(a, b netip.Prefix) int {
		if v := a.Addr().Compare(b.Addr()); v != 0 {
			return v
		}
		return a.Bits() - b.Bits()
	})
	kept := xs[:0]
	for _, p := range xs {
		if len(kept) == 0 || !kept[len(kept)-1].Contains(p.Addr()) {
			kept = append(kept, p)
		}
	}
	return kept
}
func prefixes(g AddressGroup) []string {
	kept := mergedPrefixes(g)
	out := make([]string, 0, len(kept))
	for _, p := range kept {
		out = append(out, p.String())
	}
	return out
}
func emitSets(b *strings.Builder, c Config) {
	for _, z := range c.Zones {
		fmt.Fprintf(b, "  set %s {\n    type ifname\n", symbol("zone", z.ID))
		if len(z.Interfaces) > 0 {
			xs := []string{}
			for _, n := range z.Interfaces {
				xs = append(xs, strconv.Quote(n))
			}
			fmt.Fprintf(b, "    elements = { %s }\n", strings.Join(xs, ", "))
		}
		b.WriteString("  }\n")
	}
	for _, g := range c.AddressGroups {
		typ := "ipv4_addr"
		if g.Family == "ipv6" {
			typ = "ipv6_addr"
		}
		fmt.Fprintf(b, "  set %s {\n    type %s\n    flags interval\n    elements = { ", symbol("addr", g.ID), typ)
		var buf [64]byte
		nets := mergedPrefixes(g)
		// Reserve space only for prefixes retained after overlap removal.
		if len(nets) >= 4096 && b.Cap()-b.Len() < len(nets)*16 {
			b.Grow(len(nets) * 20)
		}
		for i, p := range nets {
			if i != 0 {
				b.WriteString(", ")
			}
			b.Write(p.AppendTo(buf[:0]))
		}
		b.WriteString(" }\n  }\n")
	}
	for _, g := range c.ServiceGroups {
		fmt.Fprintf(b, "  set %s {\n    type inet_service\n    flags interval\n    elements = { %s }\n  }\n", symbol("svc", g.ID), strings.Join(servicePorts(g), ", "))
	}
}
func zoneMatch(direction, id string) string {
	if id == "" {
		return ""
	}
	return direction + " @" + symbol("zone", id)
}
func add(parts *[]string, s string) {
	if s != "" {
		*parts = append(*parts, s)
	}
}
func protocols(g ServiceGroup) []string {
	if g.Protocol == "tcp_udp" {
		return []string{"tcp", "udp"}
	}
	return []string{g.Protocol}
}
func ruleMatch(c Config, r Rule, proto string) []string {
	f, _ := groupFamily(c, r)
	p := []string{}
	if r.Schedule != nil {
		p = append(p, scheduleGuard(r))
	}
	ip := "ip"
	if f == "ipv6" {
		ip = "ip6"
	}
	if f != "any" {
		p = append(p, "meta nfproto "+f)
	}
	add(&p, zoneMatch("iifname", r.SourceZone))
	add(&p, zoneMatch("oifname", r.DestinationZone))
	address := func(field, value, group string, invert bool) {
		if group != "" {
			value = "@" + symbol("addr", group)
		}
		if value == "" {
			return
		}
		if invert {
			value = "!= " + value
		}
		p = append(p, ip+" "+field+" "+value)
	}
	if r.AccessGroup != "" {
		p = append(p, ip+" saddr @"+AccessSet(r))
	}
	address("saddr", r.Source, r.SourceGroup, r.SourceInvert)
	address("daddr", r.Destination, r.DestinationGroup, r.DestinationInvert)
	if proto != "any" {
		v := proto
		if v == "ospf" {
			v = "89"
		}
		if v == "vrrp" {
			v = "112"
		}
		if v == "icmpv6" {
			v = "ipv6-icmp"
		}
		p = append(p, "meta l4proto "+v)
	}
	if r.Service != "" {
		p = append(p, proto+" dport @"+symbol("svc", r.Service))
	} else if r.DestinationPort != 0 {
		p = append(p, proto+" dport "+strconv.Itoa(r.DestinationPort))
	}
	return p
}
func ruleLines(c Config, r Rule, tag string, revision *int64) []string {
	f, _ := groupFamily(c, r)
	ps := []string{r.Protocol}
	if r.Service != "" {
		for _, g := range c.ServiceGroups {
			if g.ID == r.Service {
				ps = protocols(g)
			}
		}
	}
	out := []string{}
	for _, proto := range ps {
		p := ruleMatch(c, r, proto)
		// Never fall through to uninspected IPv4 forwarding on a missed redirect.
		if r.HTTPS != nil {
			out = append(out, c.auditDrop(strings.Join(p, " "), revision, r.Chain, r.ID)+" counter drop comment "+strconv.Quote("gfw:https-missed:"+r.ID))
			continue
		}
		if r.Limits != nil {
			families := []string{"4", "6"}
			if f == "ipv4" {
				families = []string{"4"}
			} else if f == "ipv6" {
				families = []string{"6"}
			}
			for _, family := range families {
				match := append([]string{}, p...)
				nf := "ipv4"
				if family == "6" {
					nf = "ipv6"
				}
				match = append(match, "meta nfproto "+nf, "ct direction original", "jump "+limitGuardName(r.ID, family))
				out = append(out, strings.Join(match, " "))
			}
		}
		if c.Stateful && r.Action == "accept" && proto == "icmpv6" {
			nd := append([]string{}, p...)
			nd = append(nd, "ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }")
			if revision != nil && r.LogMode == "" {
				logged := logRule(strings.Join(nd, " "), *revision, r.Chain, r.Action, r.ID)
				if c.PacketAudit && r.Chain == "forward" {
					nd = []string{logged}
				} else {
					out = append(out, logged)
				}
			}
			nd = append(nd, "counter name "+RuleCounterName(r.ID)+" accept comment "+strconv.Quote("gfw:nd:"+r.ID))
			out = append(out, strings.Join(nd, " "))
		}
		if c.Stateful && r.Action == "accept" {
			p = append(p, "ct direction original ct state { new, established, related }")
		}
		if revision != nil && r.LogMode != "off" {
			match := strings.Join(p, " ")
			action := r.Action
			if r.LogMode == "start" || r.LogMode == "session" {
				// Only gate the log expression. Repeated SYNs already carry the
				// stamp, and inspection and counters must still see every packet.
				match += " ct state new ct label & " + labelMask(0, 63) + " != " + labelValue(ruleTag(c, r, tag))
				if r.LogMode == "session" {
					action = "session"
				}
			}
			logged := logRule(match, *revision, r.Chain, action, r.ID)
			// A timed set or an access grant can expire between two matches.
			// In strict mode only evaluate the match once, then log and decide.
			if c.PacketAudit && r.Chain == "forward" {
				p = []string{logged}
			} else {
				out = append(out, logged)
			}
		}
		if c.Stateful && r.Action == "accept" {
			stampTag := ruleTag(c, r, tag)
			p = append(p, stamp(stampTag))
		}
		p = append(p, "counter name "+RuleCounterName(r.ID), r.Action, strconv.Quote("gfw:"+r.ID))
		p[len(p)-1] = "comment " + p[len(p)-1]
		out = append(out, strings.Join(p, " "))
	}
	return out
}
func systemRules(b *strings.Builder, chain string, s *Safety) {
	if s == nil || chain == "forward" {
		return
	}
	direction, port := "iifname", "dport"
	suffix := ""
	if chain == "output" {
		direction = "oifname"
		port = "sport"
		suffix = "-reply"
	}
	fmt.Fprintf(b, "    %s \"lo\" counter accept comment \"gfw:system-loopback\"\n", direction)
	fmt.Fprintf(b, "    %s %q tcp %s %d counter accept comment \"gfw:anti-lockout%s\"\n", direction, s.LANInterface, port, s.ManagementPort, suffix)
	fmt.Fprintf(b, "    %s %q meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, packet-too-big, destination-unreachable, time-exceeded, parameter-problem } counter accept comment \"gfw:management-ipv6%s\"\n", direction, s.LANInterface, suffix)
}
func natMatch(n NAT, incoming, output bool) []string {
	p := []string{"meta nfproto ipv4"}
	if incoming {
		add(&p, zoneMatch("iifname", n.SourceZone))
	}
	if output {
		add(&p, zoneMatch("oifname", n.DestinationZone))
	}
	if n.Source != "" {
		p = append(p, "ip saddr "+n.Source)
	}
	if n.Destination != "" {
		p = append(p, "ip daddr "+n.Destination)
	}
	if n.Protocol != "any" {
		p = append(p, "meta l4proto "+n.Protocol)
	}
	if n.DestinationPort != 0 {
		p = append(p, n.Protocol+" dport "+strconv.Itoa(n.DestinationPort))
	}
	return p
}
func original(n NAT) string {
	out := "ct status dnat ct original proto-dst " + strconv.Itoa(n.DestinationPort)
	if n.Destination != "" {
		out += " ct original ip daddr " + n.Destination
	}
	return out
}
func translatedMatch(n NAT, incoming string) []string {
	p := []string{"meta nfproto ipv4", zoneMatch("iifname", incoming), zoneMatch("oifname", n.DestinationZone), "ip daddr " + n.TranslatedAddress, "meta l4proto " + n.Protocol, n.Protocol + " dport " + strconv.Itoa(n.TranslatedPort), original(n)}
	if n.Source != "" {
		p = append(p, "ip saddr "+n.Source)
	}
	return p
}
func natForwards(b *strings.Builder, c Config, tag string, revision *int64) {
	for _, n := range c.NAT {
		if !n.Enabled || n.Type != "dnat" || !n.AllowForward {
			continue
		}
		zones := []string{n.SourceZone}
		if n.Hairpin {
			zones = append(zones, n.DestinationZone)
		}
		for _, in := range zones {
			p := translatedMatch(n, in)
			p = append(p, "ct direction original ct state { new, established, related }")
			if revision != nil {
				logged := logRule(strings.Join(p, " "), *revision, "forward", "accept", "@nat-"+n.ID)
				if c.PacketAudit {
					p = []string{logged}
				} else {
					fmt.Fprintln(b, "   ", logged)
				}
			}
			replyTag := tag
			if c.PacketAudit {
				replyTag = scheduleTag(tag, Rule{ID: "@nat-" + n.ID})
			}
			p = append(p, stamp(replyTag), "counter accept comment "+strconv.Quote("gfw:nat-forward:"+n.ID))
			fmt.Fprintf(b, "    %s\n", strings.Join(p, " "))
		}
	}
}
func emitNAT(b *strings.Builder, c Config, s *Safety, revision *int64) {
	// Keep the log in the matching rule, immediately before the terminal
	// translation. Exemptions return without performing NAT.
	logMatch := func(parts []string, action, id string) []string {
		if revision == nil || action == "no_snat" {
			return parts
		}
		return append(parts, logRule("", *revision, "nat", action, "@nat-"+id))
	}
	enabled := c.HasHTTPS()
	for _, n := range c.NAT {
		enabled = enabled || n.Enabled
	}
	if !enabled {
		return
	}
	b.WriteString("  chain nat_in {\n    type nat hook prerouting priority -100; policy accept;\n")
	if s != nil {
		fmt.Fprintf(b, "    iifname %q tcp dport %d return comment \"gfw:nat-anti-lockout\"\n", s.LANInterface, s.ManagementPort)
	}
	for _, n := range c.NAT {
		if !n.Enabled || n.Type != "dnat" {
			continue
		}
		p := natMatch(n, true, false)
		p = append(logMatch(p, "dnat", n.ID), "counter dnat ip to "+n.TranslatedAddress+":"+strconv.Itoa(n.TranslatedPort), "comment "+strconv.Quote("gfw:nat:"+n.ID))
		fmt.Fprintf(b, "    %s\n", strings.Join(p, " "))
		if n.Hairpin {
			hair := n
			hair.SourceZone = n.DestinationZone
			p = natMatch(hair, true, false)
			p = append(logMatch(p, "dnat", n.ID), "counter dnat ip to "+n.TranslatedAddress+":"+strconv.Itoa(n.TranslatedPort), "comment "+strconv.Quote("gfw:hairpin-dnat:"+n.ID))
			fmt.Fprintf(b, "    %s\n", strings.Join(p, " "))
		}
	}
	if c.HasHTTPS() {
		b.WriteString("    meta nfproto ipv4 tcp dport 443 fib daddr type unicast jump https_select\n")
	}
	b.WriteString("  }\n  chain nat_out {\n    type nat hook postrouting priority 100; policy accept;\n")
	// Hairpin SNAT is restricted by the original DNAT tuple and internal target.
	for _, n := range c.NAT {
		if n.Enabled && n.Type == "dnat" && n.Hairpin {
			p := translatedMatch(n, n.DestinationZone)
			p = append(logMatch(p, "masquerade", n.ID), "counter masquerade comment "+strconv.Quote("gfw:hairpin-snat:"+n.ID))
			fmt.Fprintf(b, "    %s\n", strings.Join(p, " "))
		}
	}
	for _, n := range c.NAT {
		if !n.Enabled || n.Type == "dnat" {
			continue
		}
		p := natMatch(n, true, true)
		action := "masquerade"
		if n.Type == "snat" {
			action = "snat ip to " + n.TranslatedAddress
		}
		if n.Type == "no_snat" {
			action = "return"
		}
		p = append(logMatch(p, n.Type, n.ID), "counter "+action, "comment "+strconv.Quote("gfw:nat:"+n.ID))
		fmt.Fprintf(b, "    %s\n", strings.Join(p, " "))
	}
	b.WriteString("  }\n")
}
func compile(c Config, safety *Safety, revision *int64, lanes int) (string, error) {
	c = Canonical(c)
	if err := Validate(c); err != nil {
		return "", err
	}
	if safety != nil {
		if err := SafetyCheck(c, *safety); err != nil {
			return "", err
		}
	}
	tag := generation(c, safety)
	var b strings.Builder
	b.WriteString("# Generated GFW table; transactional application through gfw-agent only.\n# Reserve low 64 conntrack label bits for GFW; high bits are preserved.\n# Suricata inspects allowed transit after this hook.\ntable inet gfw {\n  comment \"" + Owner + "\"\n")
	if revision != nil {
		fmt.Fprintf(&b, "  counter %s { }\n  counter %s { }\n", traffic.SeenCounter, traffic.LoggedCounter)
	}
	for _, rule := range c.Rules {
		if rule.Enabled {
			fmt.Fprintf(&b, "  counter %s { }\n", RuleCounterName(rule.ID))
		}
	}
	if c.PacketAudit {
		emitAuditHooks(&b, c, revision)
		queue := strconv.Itoa(l7.AuditQueue)
		if lanes > 1 {
			queue = fmt.Sprintf("symhash mod %d offset %d", lanes, l7.AuditQueue)
		}
		fmt.Fprintf(&b, "  chain packet_audit {\n    type filter hook forward priority -5; policy drop;\n    counter queue to %s\n  }\n", queue)
	}
	emitSets(&b, c)
	if c.Quarantine != nil {
		b.WriteString("  set gfw_tmp4 { type ipv4_addr; flags timeout; size 1024; }\n  set gfw_tmp6 { type ipv6_addr; flags timeout; size 1024; }\n")
	}
	seenAccess := map[string]bool{}
	for _, r := range c.Rules {
		if r.Enabled && r.AccessGroup != "" && !seenAccess[AccessSet(r)] {
			seenAccess[AccessSet(r)] = true
			fmt.Fprintf(&b, "  set %s { type %s_addr; flags timeout; size 1024; }\n", AccessSet(r), r.Family)
		}
	}
	emitLimits(&b, c, tag, revision)
	emitScheduleSets(&b, c, time.Now())
	emitGateways(&b, c, tag)
	feedSets := emitFeedSets(&b, c.SecurityFeed)
	blocks := auditPortBlocks(&b, c, tag, revision)
	for _, chain := range []string{"input", "forward", "output"} {
		verdict := "drop"
		if chain == "output" {
			verdict = "accept"
		}
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook %s priority 0; policy %s;\n", chain, chain, verdict)
		systemRules(&b, chain, safety)
		if chain == "forward" {
			c.emitQuarantine(&b, safety, revision)
			emitFeedRules(&b, feedSets, revision)
		}
		if c.Stateful {
			if revision != nil {
				fmt.Fprintln(&b, "   ", logRule("ct state invalid", *revision, chain, "drop", "@invalid"))
			}
			b.WriteString("    ct state invalid counter drop comment \"gfw:state-invalid\"\n")
			if c.HasHTTPS() {
				httpsFilter(&b, chain)
			}
			if c.PacketAudit && chain == "forward" {
				auditReplies(&b, c, tag, revision)
			} else {
				fmt.Fprintf(&b, "    ct direction reply ct state { established, related } ct label & %s == %s counter accept comment \"gfw:state-reply\"\n", labelMask(0, 63), labelValue(tag))
				if chain == "forward" {
					for _, profile := range c.InspectionProfiles() {
						fmt.Fprintf(&b, "    ct direction reply ct state { established, related } ct label & %s == %s counter accept comment \"gfw:inspection-reply-%d\"\n", labelMask(0, 63), labelValue(inspectionTag(tag, profile)), profile.ID())
					}
				}
			}
			if chain == "forward" && c.Flowtable != nil && c.FlowRuleCount() > 0 {
				fmt.Fprintf(&b, "    ct direction reply ct state { established, related } ct label & %s == %s counter accept comment \"gfw:flow-reply\"\n", labelMask(flowPairBits, 63), labelValue(fastGeneration(tag)))
			}
		}
		if c.Stateful {
			for _, r := range c.Rules {
				if chain == "forward" && r.Enabled && r.AccessGroup != "" {
					ip := "ip"
					if r.Family == "ipv6" {
						ip = "ip6"
					}
					label := fmt.Sprintf("ct label & %s == %s", labelMask(0, 63), labelValue(scheduleTag(tag, r)))
					expired := fmt.Sprintf("%s ct direction reply %s daddr != @%s", label, ip, AccessSet(r))
					fmt.Fprintf(&b, "    %s counter drop comment %q\n", c.auditDrop(expired, revision, chain, r.ID), "gfw:portal-expired:"+r.ID)
					if r.Schedule == nil && !c.PacketAudit {
						fmt.Fprintf(&b, "    %s ct direction reply ct state { established, related } %s daddr @%s counter accept comment %q\n", label, ip, AccessSet(r), "gfw:portal-reply:"+r.ID)
					}
				} else if !c.PacketAudit && chain == "forward" && r.Enabled && r.L7 != nil && r.Schedule == nil {
					fmt.Fprintf(&b, "    ct direction reply ct state { established, related } ct label & %s == %s counter accept comment %q\n", labelMask(0, 63), labelValue(scheduleTag(tag, r)), "gfw:l7-reply:"+r.ID)
				}
				if !r.Enabled || r.Schedule == nil || r.Action != "accept" {
					continue
				}
				label := fmt.Sprintf("ct label & %s == %s", labelMask(0, 63), labelValue(scheduleTag(tag, r)))
				expired := fmt.Sprintf("%s meta time != @%s", label, scheduleName(r))
				fmt.Fprintf(&b, "    %s counter drop comment %q\n", c.auditDrop(expired, revision, chain, r.ID), "gfw:schedule-expired:"+r.ID)
				end := fmt.Sprintf("%s meta time @%s_end", label, scheduleName(r))
				fmt.Fprintf(&b, "    %s counter drop comment %q\n", c.auditDrop(end, revision, chain, r.ID), "gfw:schedule-end:"+r.ID)
				replyChain := r.Chain
				if replyChain == "input" {
					replyChain = "output"
				} else if replyChain == "output" {
					replyChain = "input"
				}
				if replyChain == chain && !(chain == "forward" && c.PacketAudit) {
					fmt.Fprintf(&b, "    %s ct direction reply ct state { established, related } %s counter accept comment %q\n", scheduleGuard(r), label, "gfw:scheduled-reply:"+r.ID)
				}
			}
		}

		for i := 0; i < len(c.Rules); i++ {
			r := c.Rules[i]
			if r.Enabled && r.Chain == chain {
				if end := blocks[i]; end > i {
					fmt.Fprintf(&b, "    %s dport %d-%d jump audit_ports_%d\n", r.Protocol, r.DestinationPort, c.Rules[end-1].DestinationPort, i)
					i = end - 1
					continue
				}
				for _, line := range ruleLines(c, r, tag, revision) {
					fmt.Fprintf(&b, "    %s\n", line)
				}
			}
		}
		if chain == "forward" {
			natForwards(&b, c, tag, revision)
		}
		if c.Stateful && chain == "output" {
			fmt.Fprintf(&b, "    ct direction original ct state { new, established, related } %s counter accept comment \"gfw:state-local-output\"\n", stamp(tag))
		}
		if revision != nil && verdict == "drop" {
			fmt.Fprintln(&b, "   ", logRule("", *revision, chain, "drop", "@default"))
		}
		b.WriteString("  }\n")
	}
	emitL7(&b, c, tag)
	emitHTTPS(&b, c, tag, feedSets, revision)
	emitNAT(&b, c, safety, revision)
	b.WriteString("}\n")
	return b.String(), nil
}

func logRule(match string, revision int64, direction, action, id string) string {
	prefix := fmt.Sprintf("gfw:%d:%s:%s:%s", revision, direction, action, id)
	return strings.TrimSpace(fmt.Sprintf("%s counter name %q counter name %q log prefix %q group %d snaplen 128", match, traffic.SeenCounter, traffic.LoggedCounter, prefix, traffic.Group))
}

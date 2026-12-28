package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

type Limits struct {
	Connections  int      `json:"connections"`
	NewPerSecond int      `json:"new_per_second"`
	Burst        int      `json:"burst"`
	SYNPerSecond int      `json:"syn_per_second"`
	SYNBurst     int      `json:"syn_burst"`
	Exemptions   []string `json:"exemptions,omitempty"`
}

func validateLimits(c Config, r Rule) error {
	l := r.Limits
	if l == nil {
		return nil
	}
	if !c.Stateful || r.Action != "accept" || r.FastPath {
		return fmt.Errorf("лимиты требуют stateful, разрешающего правила и обычного пути обработки")
	}
	ps := []string{r.Protocol}
	if r.Service != "" {
		for _, g := range c.ServiceGroups {
			if g.ID == r.Service {
				ps = protocols(g)
			}
		}
	}
	for _, p := range ps {
		if p != "tcp" && p != "udp" {
			return fmt.Errorf("лимиты поддерживают только TCP/UDP")
		}
	}
	if l.SYNPerSecond > 0 && !containsProtocol(ps, "tcp") {
		return fmt.Errorf("SYN-лимит требует TCP")
	}
	if l.Connections == 0 && l.NewPerSecond == 0 && l.SYNPerSecond == 0 {
		return fmt.Errorf("укажите хотя бы один лимит")
	}
	for _, n := range []int{l.Connections, l.NewPerSecond, l.Burst, l.SYNPerSecond, l.SYNBurst} {
		if n < 0 || n > 1000000 {
			return fmt.Errorf("значения лимитов должны быть 0–1000000")
		}
	}
	if l.NewPerSecond > 0 && l.Burst < 1 || l.NewPerSecond == 0 && l.Burst != 0 || l.SYNPerSecond > 0 && l.SYNBurst < 1 || l.SYNPerSecond == 0 && l.SYNBurst != 0 {
		return fmt.Errorf("для заданной скорости укажите положительный burst")
	}
	if len(l.Exemptions) > 256 {
		return fmt.Errorf("не более 256 исключений лимитов")
	}
	for _, value := range l.Exemptions {
		p, err := netip.ParsePrefix(value)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("исключения лимитов: укажите сеть CIDR без битов хоста")
		}
	}
	return nil
}
func containsProtocol(values []string, wanted string) bool {
	for _, v := range values {
		if v == wanted {
			return true
		}
	}
	return false
}
func LimitCounterName(id, kind, family string) string { return symbol("lim"+kind+family, id) }
func LimitEventID(id, kind string) string             { return "lim-" + kind + "-" + id }
func limitGuardName(id, family string) string         { return symbol("guard"+family, id) }

type limitStage struct {
	kind               string
	rate, burst, count int
}

func limitStages(l *Limits) []limitStage {
	stages := []limitStage{}
	if l.SYNPerSecond > 0 {
		stages = append(stages, limitStage{kind: "s", rate: l.SYNPerSecond, burst: l.SYNBurst})
	}
	if l.NewPerSecond > 0 {
		stages = append(stages, limitStage{kind: "n", rate: l.NewPerSecond, burst: l.Burst})
	}
	if l.Connections > 0 {
		stages = append(stages, limitStage{kind: "c", count: l.Connections})
	}
	return stages
}
func ruleTag(c Config, r Rule, tag string) string {
	if (c.PacketAudit && r.Chain == "forward") || r.Schedule != nil || r.L7 != nil || r.AccessGroup != "" {
		return scheduleTag(tag, r)
	}
	if r.Inspection != nil {
		return inspectionTag(tag, *r.Inspection)
	}
	if c.Flowtable != nil && r.FastPath && !r.LogRequired && !HasSchedules(c) {
		return fastGeneration(tag)
	}
	return tag
}

// Each under-limit stage must explicitly return. Allocation failure or an
// exhausted bucket falls through to a terminal drop, including a full set.
func emitLimits(b *strings.Builder, c Config, tag string, revision *int64) {
	for _, r := range c.Rules {
		if !r.Enabled || r.Limits == nil {
			continue
		}
		for _, family := range []string{"4", "6"} {
			ip, typ := "ip", "ipv4_addr"
			if family == "6" {
				ip, typ = "ip6", "ipv6_addr"
			}
			guard := limitGuardName(r.ID, family)
			for _, stage := range limitStages(r.Limits) {
				name := LimitCounterName(r.ID, stage.kind, family)
				fmt.Fprintf(b, "  counter %s { }\n", name)
				flags := "dynamic"
				timeout := ""
				if stage.rate > 0 {
					flags += ",timeout"
					seconds := max(60, stage.burst/stage.rate+1)
					timeout = fmt.Sprintf(" timeout %ds;", seconds)
				}
				fmt.Fprintf(b, "  set %s { type %s; flags %s; size 65535;%s }\n", name, typ, flags, timeout)
				fmt.Fprintf(b, "  chain %s {\n", name)
				if stage.count > 0 {
					// ct count is an over-limit match evaluated against conntrack.
					// Under-limit connections fall through to the next stage; excess
					// ones reach the counter and terminal drop below.
					fmt.Fprintf(b, "    ct state new add @%s { %s saddr ct count over %d }\n", name, ip, stage.count)
				} else {
					fmt.Fprintf(b, "    update @%s { %s saddr limit rate %d/second burst %d packets } return\n", name, ip, stage.rate, stage.burst)
				}
				fmt.Fprintf(b, "    counter name %s\n", name)
				if revision != nil {
					fmt.Fprintln(b, "   ", logRule("", *revision, r.Chain, "drop", LimitEventID(r.ID, stage.kind)))
				}
				fmt.Fprintf(b, "    counter name %s drop\n  }\n", RuleCounterName(r.ID))
			}
			fmt.Fprintf(b, "  chain %s {\n", guard)
			for _, value := range r.Limits.Exemptions {
				prefix, _ := netip.ParsePrefix(value)
				if prefix.Addr().Is4() == (family == "4") {
					fmt.Fprintf(b, "    %s saddr %s return\n", ip, value)
				}
			}
			for _, stage := range limitStages(r.Limits) {
				name := LimitCounterName(r.ID, stage.kind, family)
				if stage.kind == "s" {
					fmt.Fprintf(b, "    ct state new tcp flags & (syn | ack) == syn jump %s\n", name)
				} else {
					fmt.Fprintf(b, "    ct state new ct label & %s != %s jump %s\n", labelMask(0, 63), labelValue(ruleTag(c, r, tag)), name)
				}
			}
			b.WriteString("  }\n")
		}
	}
}

package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/rkislov/gfw/internal/inspection"
)

func validateHTTPS(c Config, r Rule) error {
	var src, dst string
	for _, z := range c.Zones {
		if z.ID == r.SourceZone {
			src = z.Kind
		}
		if z.ID == r.DestinationZone {
			dst = z.Kind
		}
	}
	family, _ := groupFamily(c, r)
	if !c.Stateful || r.Chain != "forward" || r.Action != "accept" || (src != "lan" && src != "vpn" && src != "dmz") || dst != "wan" || family != "ipv4" || r.Protocol != "tcp" || r.DestinationPort != 443 || r.Service != "" {
		return errors.New("HTTPS требует разрешённого транзита IPv4 TCP/443 из LAN, VPN или DMZ в WAN с отслеживанием соединений")
	}
	if r.Inspection != nil || r.FastPath || r.Limits != nil || r.Schedule != nil {
		return errors.New("для HTTPS отключите NFQUEUE, ускорение, расписание и лимиты этого правила")
	}
	if !r.HTTPS.Valid() {
		return errors.New("выберите проверку HTTPS и укажите до 128 исключений вида example.org или *.example.org")
	}
	return nil
}
func (c *Config) HasHTTPS() bool { return c.lastHTTPS() >= 0 }
func (c *Config) lastHTTPS() int {
	if c != nil {
		for i := len(c.Rules) - 1; i >= 0; i-- {
			if c.Rules[i].Enabled && c.Rules[i].HTTPS != nil {
				return i
			}
		}
	}
	return -1
}
func (c *Config) RequiresRuleV22() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.HTTPS != nil {
				return true
			}
		}
	}
	return false
}

// A DNAT status alone cannot distinguish a redirect from port forwarding.
// Bind each connection to the exact rule in this generation.
func httpsLabel(tag, id string) uint64 {
	digest := sha256.Sum256([]byte(tag + ":" + id))
	return 0x4748000000000000 | binary.BigEndian.Uint64(digest[:8])>>16
}
func (c *Config) HTTPSRules(s Safety) map[uint64]inspection.Target {
	if !c.HasHTTPS() {
		return nil
	}
	tag := generation(Canonical(*c), &s)
	out := make(map[uint64]inspection.Target)
	for _, r := range c.Rules {
		if r.Enabled && r.HTTPS != nil {
			out[httpsLabel(tag, r.ID)] = inspection.Target{RuleID: r.ID, Rule: r.Name, Profile: *r.HTTPS}
		}
	}
	return out
}

func emitHTTPS(b *strings.Builder, c Config, tag string, sets []feedSet, revision *int64) {
	last := c.lastHTTPS()
	if last < 0 {
		return
	}
	b.WriteString("  chain https_select {\n")
	// Leave feed matches to forward so that the original drop and its log
	// remain authoritative even when another service shares the destination.
	for _, set := range sets {
		if set.match != "ip" {
			continue
		}
		for _, dir := range []string{"saddr", "daddr"} {
			match := "ip " + dir + " @feed_ip"
			if set.exceptions {
				match += " ip " + dir + " != @feed_allow_ip"
			}
			fmt.Fprintln(b, "   ", match, "return")
		}
	}
	// Mirror first-match ordering before routing. Any earlier matching rule
	// stays in the normal forward path, including its limits and verdict.
	for _, r := range c.Rules[:last+1] {
		family, _ := groupFamily(c, r)
		if !r.Enabled || r.Chain != "forward" || family == "ipv6" || r.DestinationPort != 0 && r.DestinationPort != 443 {
			continue
		}
		proto := r.Protocol
		if r.Service != "" {
			for _, g := range c.ServiceGroups {
				if g.ID == r.Service {
					proto = g.Protocol
					break
				}
			}
		}
		if proto == "tcp_udp" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "any" {
			continue
		}
		match := strings.Join(ruleMatch(c, r, proto), " ")
		match = strings.Replace(match, "oifname @", "fib daddr . mark oifname @", 1)
		if r.HTTPS == nil {
			fmt.Fprintf(b, "    %s return\n", match)
			continue
		}
		if revision != nil && r.LogMode != "off" {
			action := "accept"
			if r.LogMode == "session" {
				action = "session"
			}
			fmt.Fprintln(b, "   ", logRule(match, *revision, "forward", action, r.ID))
		}
		fmt.Fprintf(b, "    %s %s counter name %s redirect to :%d comment %q\n", match, stamp(fmt.Sprintf("0x%016x", httpsLabel(tag, r.ID))), RuleCounterName(r.ID), inspection.HTTPSPort, "gfw:https:"+r.ID)
	}
	b.WriteString("  }\n")
}

func httpsFilter(b *strings.Builder, chain string) {
	match := "ct status dnat ct original proto-dst 443 ct label & " + labelMask(48, 63) + " == " + labelValue("0x4748000000000000")
	switch chain {
	case "input":
		fmt.Fprintf(b, "    tcp dport %d ct direction original %s counter accept comment \"gfw:https-in\"\n", inspection.HTTPSPort, match)
		fmt.Fprintf(b, "    tcp dport %d counter drop comment \"gfw:https-direct\"\n", inspection.HTTPSPort)
	case "output":
		fmt.Fprintf(b, "    tcp sport %d ct direction reply %s counter accept comment \"gfw:https-out\"\n", inspection.HTTPSPort, match)
	}
}

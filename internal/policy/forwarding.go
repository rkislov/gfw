package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// Use stable identifiers, independent of UI order. The agent checks collisions.
func GatewayMark(key string) uint32 {
	h := sha256.Sum256([]byte("gfw-route:" + key))
	return 0x47000000 | (binary.BigEndian.Uint32(h[:4]) & 0xffffff)
}
func (c *Config) HasRoutingRules() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.Gateway != "" || r.Protocol == "ospf" {
				return true
			}
		}
	}
	return false
}
func validateGateway(c Config, r Rule) error {
	if r.L7.UsesSDWAN() && (!strings.HasPrefix(r.Gateway, "group:") || (r.Protocol != "tcp" && r.Protocol != "udp") || r.Service != "") {
		return fmt.Errorf("SD-WAN по приложениям требует группы шлюзов и явного протокола TCP или UDP")
	}
	if r.Gateway == "" {
		return nil
	}
	if !validCaption(r.Gateway, 64) || !(strings.HasPrefix(r.Gateway, "wan:") || strings.HasPrefix(r.Gateway, "group:")) || r.Chain != "forward" || r.Action != "accept" || r.Family == "any" || r.FastPath || r.HTTPS != nil || r.DestinationZone != "" {
		return fmt.Errorf("условная маршрутизация требует разрешающего правила транзита IPv4 или IPv6 без Fast Path, HTTPS-прокси и выходной зоны")
	}
	for _, z := range c.Zones {
		if z.ID == r.SourceZone && (z.Kind == "lan" || z.Kind == "dmz" || z.Kind == "vpn") {
			return nil
		}
	}
	return fmt.Errorf("выберите входную зону LAN, DMZ или VPN")
}
func emitGateways(b *strings.Builder, c Config, tag string) {
	last := -1
	for i, r := range c.Rules {
		if r.Enabled && r.Gateway != "" {
			last = i
		}
	}
	if last < 0 {
		return
	}
	// A first connection cannot be classified before its route is chosen.
	// Remember only allowed endpoints on this rule, separately for each client.
	var learn strings.Builder
	for _, r := range c.Rules {
		if !r.Enabled || !r.L7.UsesSDWAN() {
			continue
		}
		set := symbol("sdwan", r.ID)
		fmt.Fprintf(b, "  set %s { type %s_addr . %s_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 60s; size 4096; }\n", set, r.Family, r.Family)
		fmt.Fprintf(&learn, "    ct direction original ct label & %s == %s meta mark & 0xffff0000 == 0x4c380000 update @%s { %s timeout 60s }\n", labelMask(0, 63), labelValue(scheduleTag(tag, r)), set, appTuple(r))
	}
	if learn.Len() > 0 {
		b.WriteString("  chain sdwan_learn {\n    type filter hook postrouting priority 90; policy accept;\n")
		b.WriteString(learn.String())
		b.WriteString("    meta mark 0x4c380000 meta mark set 0 return\n    meta mark & 0xffff0000 == 0x4c380000 meta mark set (meta mark & 0xffff) | 0x4c370000\n  }\n")
	}
	// After DNAT, before route lookup. Filter, NFQUEUE and NAT still run as usual.
	b.WriteString("  chain route_select {\n    type filter hook prerouting priority -90; policy accept;\n    ct direction reply return\n    ct status dnat return\n    fib daddr type local return\n    meta mark != 0 return\n")
	for i := 0; i <= last; i++ {
		r := c.Rules[i]
		if !r.Enabled || r.Chain != "forward" {
			continue
		}
		ps := []string{r.Protocol}
		if r.Service != "" {
			for _, g := range c.ServiceGroups {
				if g.ID == r.Service {
					ps = protocols(g)
					break
				}
			}
		}
		for _, proto := range ps {
			// Only the route preselector returns here. FORWARD still evaluates,
			// counts and logs the original rules individually, in order.
			end := routePortEnd(c, i, last)
			parts := ruleMatch(c, r, proto)
			if end > i {
				parts[len(parts)-1] += fmt.Sprintf("-%d", c.Rules[end].DestinationPort)
				i = end
			}
			// A veth send can run this hook synchronously on the VPP worker.
			// Avoid a FIB lookup for every unrelated address and port.
			for j, part := range parts {
				if strings.HasPrefix(part, "oifname @") {
					copy(parts[j:], parts[j+1:])
					parts[len(parts)-1] = "fib daddr . mark " + part
					break
				}
			}
			match := strings.Join(parts, " ")
			if r.L7.UsesSDWAN() {
				// Pin only new, unmarked flows. Never change the current connection
				// on detection or expiry. The group itself still follows SLA failover.
				mark := GatewayMark(r.Gateway)
				fmt.Fprintf(b, "    %s ct mark 0x%08x meta mark set ct mark return\n", match, mark)
				fmt.Fprintf(b, "    %s ct state new ct mark 0 ct status & confirmed != confirmed %s @%s counter ct mark set 0x%08x meta mark set ct mark return\n", match, appTuple(r), symbol("sdwan", r.ID), mark)
			} else if r.Gateway != "" {
				match += fmt.Sprintf(" meta mark set 0x%08x", GatewayMark(r.Gateway))
			}
			fmt.Fprintln(b, "   ", match, "return")
		}
	}
	b.WriteString("  }\n")
}

// Collapse only consecutive, identical return predicates in route_select.
// Compare the emitted matches with the port normalised, including negation
// and all zone, family and group conditions. Never cross a route decision.
func routePortEnd(c Config, start, last int) int {
	r := c.Rules[start]
	if r.Gateway != "" || r.Service != "" || r.DestinationPort == 0 ||
		(r.Protocol != "udp" && r.Protocol != "tcp") || r.Schedule != nil || r.AccessGroup != "" {
		return start
	}
	key := strings.Join(ruleMatch(c, r, r.Protocol), " ")
	end := start
	for end < last {
		n := c.Rules[end+1]
		if !n.Enabled || n.Chain != "forward" || n.Gateway != "" || n.Service != "" ||
			n.Protocol != r.Protocol || n.DestinationPort != r.DestinationPort+end+1-start ||
			n.Schedule != nil || n.AccessGroup != "" {
			break
		}
		n.DestinationPort = r.DestinationPort
		if strings.Join(ruleMatch(c, n, n.Protocol), " ") != key {
			break
		}
		end++
	}
	return end
}

func appTuple(r Rule) string {
	ip := "ip"
	if r.Family == "ipv6" {
		ip = "ip6"
	}
	return ip + " saddr . " + ip + " daddr . meta l4proto . " + r.Protocol + " dport"
}

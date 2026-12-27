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
func emitGateways(b *strings.Builder, c Config) {
	last := -1
	for i, r := range c.Rules {
		if r.Enabled && r.Gateway != "" {
			last = i
		}
	}
	if last < 0 {
		return
	}
	// After DNAT, before route lookup. Filter, NFQUEUE and NAT still run as usual.
	b.WriteString("  chain route_select {\n    type filter hook prerouting priority -90; policy accept;\n    ct direction reply return\n    ct status dnat return\n    fib daddr type local return\n    meta mark != 0 return\n")
	for _, r := range c.Rules[:last+1] {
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
			match := strings.Join(ruleMatch(c, r, proto), " ")
			match = strings.Replace(match, "oifname @", "fib daddr . mark oifname @", 1)
			if r.Gateway != "" {
				match += fmt.Sprintf(" meta mark set 0x%08x", GatewayMark(r.Gateway))
			}
			fmt.Fprintln(b, "   ", match, "return")
		}
	}
	b.WriteString("  }\n")
}

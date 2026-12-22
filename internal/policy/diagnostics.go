package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

type Probe struct {
	Direction       string `json:"direction"`
	Source          string `json:"source"`
	Destination     string `json:"destination"`
	Protocol        string `json:"protocol"`
	SourcePort      int    `json:"source_port"`
	DestinationPort int    `json:"destination_port"`
	Incoming        string `json:"incoming"`
	Outgoing        string `json:"outgoing"`
}

type Diagnosis struct {
	Action  string   `json:"action"`
	Reason  string   `json:"reason"`
	RuleID  string   `json:"rule_id,omitempty"`
	Steps   []string `json:"steps"`
	Shadows []Shadow `json:"shadows"`
}
type Shadow struct {
	RuleID string `json:"rule_id"`
	By     string `json:"by"`
}

func inPrefix(value string, address netip.Addr) bool {
	if value == "" {
		return true
	}
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix.Contains(address)
}
func inNetworks(values []string, address netip.Addr) bool {
	for _, value := range values {
		if inPrefix(value, address) {
			return true
		}
	}
	return false
}
func zoneContains(c Config, id, iface string) bool {
	if id == "" {
		return true
	}
	for _, zone := range c.Zones {
		if zone.ID == id {
			return slices.Contains(zone.Interfaces, iface)
		}
	}
	return false
}
func addressMatches(c Config, group, prefix string, address netip.Addr) bool {
	if !inPrefix(prefix, address) {
		return false
	}
	if group == "" {
		return true
	}
	for _, g := range c.AddressGroups {
		if g.ID == group {
			return g.hasAddress(address)
		}
	}
	return false
}
func serviceMatches(c Config, r Rule, p Probe) bool {
	if r.Service == "" {
		return (r.Protocol == "any" || r.Protocol == p.Protocol) && (r.DestinationPort == 0 || r.DestinationPort == p.DestinationPort)
	}
	for _, g := range c.ServiceGroups {
		if g.ID != r.Service || !slices.Contains(protocols(g), p.Protocol) {
			continue
		}
		for _, value := range g.Ports {
			first, last, _ := portRange(value)
			if p.DestinationPort >= first && p.DestinationPort <= last {
				return true
			}
		}
	}
	return false
}

// Diagnose models a new, original-direction packet at the GFW nftables hooks.
// Routing has already selected the supplied outgoing interface. XDP and IPS
// verdicts are runtime decisions outside this policy model.
func Diagnose(c Config, safety *Safety, p Probe) (Diagnosis, error) {
	result := Diagnosis{Steps: []string{}, Shadows: []Shadow{}}
	c = Canonical(c)
	if err := Validate(c); err != nil {
		return result, err
	}
	source, err := netip.ParseAddr(p.Source)
	if err != nil || source.Zone() != "" || source.Is4In6() {
		return result, fmt.Errorf("некорректный IP источника")
	}
	destination, err := netip.ParseAddr(p.Destination)
	if err != nil || destination.Zone() != "" || destination.Is4In6() || destination.Is4() != source.Is4() {
		return result, fmt.Errorf("нужны IP одного семейства")
	}
	if !slices.Contains([]string{"input", "forward", "output"}, p.Direction) || !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6"}, p.Protocol) {
		return result, fmt.Errorf("неизвестное направление или протокол")
	}
	if p.SourcePort < 0 || p.SourcePort > 65535 || p.DestinationPort < 0 || p.DestinationPort > 65535 ||
		((p.Protocol == "tcp" || p.Protocol == "udp") && (p.SourcePort == 0 || p.DestinationPort == 0)) ||
		(p.Protocol == "icmp" && !source.Is4()) || (p.Protocol == "icmpv6" && source.Is4()) {
		return result, fmt.Errorf("проверьте семейство IP и порты 1–65535 для TCP/UDP")
	}
	if p.Direction != "output" && !interfaceName.MatchString(p.Incoming) || p.Direction != "input" && !interfaceName.MatchString(p.Outgoing) {
		return result, fmt.Errorf("укажите интерфейсы для выбранного направления")
	}
	result.Shadows = shadowedRules(c)
	finish := func(action, reason, id string) (Diagnosis, error) {
		result.Action, result.Reason, result.RuleID = action, reason, id
		return result, nil
	}
	var translated *NAT
	if source.Is4() && p.Direction != "output" {
		for _, n := range c.NAT {
			if !n.Enabled || n.Type != "dnat" || !inPrefix(n.Source, source) || !inPrefix(n.Destination, destination) ||
				(n.Protocol != "any" && n.Protocol != p.Protocol) || (n.DestinationPort != 0 && n.DestinationPort != p.DestinationPort) {
				continue
			}
			if !zoneContains(c, n.SourceZone, p.Incoming) && !(n.Hairpin && zoneContains(c, n.DestinationZone, p.Incoming)) {
				continue
			}
			destination = netip.MustParseAddr(n.TranslatedAddress)
			p.DestinationPort = n.TranslatedPort
			copy := n
			translated = &copy
			result.Steps = append(result.Steps, fmt.Sprintf("DNAT «%s»: назначение %s:%d", n.Name, destination, p.DestinationPort))
			break
		}
	}
	if safety != nil && p.Direction != "forward" {
		if err := safety.Validate(); err != nil {
			return result, err
		}
		iface := p.Incoming
		port := p.DestinationPort
		if p.Direction == "output" {
			iface = p.Outgoing
			port = p.SourcePort
		}
		if iface == "lo" {
			return finish("accept", "Системное разрешение loopback", "@loopback")
		}
		if iface == safety.LANInterface && p.Protocol == "tcp" && port == safety.ManagementPort {
			return finish("accept", "Защита доступа к панели из LAN (anti-lockout)", "@anti-lockout")
		}
		if iface == safety.LANInterface && p.Protocol == "icmpv6" {
			return finish("unknown", "Для системного разрешения IPv6 нужен тип ICMPv6", "")
		}
	}
	if p.Direction == "forward" && c.SecurityFeed != nil {
		for _, address := range []netip.Addr{source, destination} {
			if inNetworks(c.SecurityFeed.Values, address) && !inNetworks(c.SecurityFeed.Exceptions, address) {
				return finish("drop", "Адрес присутствует в Security Feed", "@feed")
			}
		}
	}
	for _, r := range c.Rules {
		if !r.Enabled || !r.Schedule.Active(time.Now()) || r.Chain != p.Direction {
			continue
		}
		family, _ := groupFamily(c, r)
		if family == "ipv4" && !source.Is4() || family == "ipv6" && source.Is4() {
			continue
		}
		if zoneContains(c, r.SourceZone, p.Incoming) && zoneContains(c, r.DestinationZone, p.Outgoing) &&
			addressMatches(c, r.SourceGroup, r.Source, source) && addressMatches(c, r.DestinationGroup, r.Destination, destination) && serviceMatches(c, r, p) {
			if r.Limits != nil && !inNetworks(r.Limits.Exemptions, source) {
				return finish("unknown", "Подходит правило «"+r.Name+"», результат зависит от текущих счётчиков лимитов на узле", r.ID)
			}
			return finish(r.Action, "Первое подходящее правило «"+r.Name+"»", r.ID)
		}
	}
	if translated != nil && translated.AllowForward && c.Stateful && p.Direction == "forward" && zoneContains(c, translated.DestinationZone, p.Outgoing) {
		return finish("accept", "Разрешение проброса портов «"+translated.Name+"»", "@nat-"+translated.ID)
	}
	if p.Direction == "output" {
		return finish("accept", "Политика по умолчанию для трафика от устройства", "@default")
	}
	return finish("drop", "Подходящих разрешений нет, применяется блокировка по умолчанию", "@default")
}

// Only report complete coverage that can be proven by one preceding rule.
func shadowedRules(c Config) []Shadow {
	result := []Shadow{}
	for i, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		for _, a := range c.Rules[:i] {
			if !a.Enabled || a.Schedule != nil || a.Chain != r.Chain {
				continue
			}
			af, _ := groupFamily(c, a)
			rf, _ := groupFamily(c, r)
			if af != "any" && af != rf {
				continue
			}
			if a.SourceZone != "" && a.SourceZone != r.SourceZone || a.DestinationZone != "" && a.DestinationZone != r.DestinationZone {
				continue
			}
			if a.SourceGroup != "" && a.SourceGroup != r.SourceGroup || a.DestinationGroup != "" && a.DestinationGroup != r.DestinationGroup {
				continue
			}
			if !prefixCovers(a.Source, r.Source) || !prefixCovers(a.Destination, r.Destination) {
				continue
			}
			if a.Service != "" {
				if a.Service != r.Service {
					continue
				}
			} else if r.Service != "" {
				if a.Protocol != "any" || a.DestinationPort != 0 {
					continue
				}
			} else if a.Protocol != "any" && a.Protocol != r.Protocol || a.DestinationPort != 0 && a.DestinationPort != r.DestinationPort {
				continue
			}
			result = append(result, Shadow{r.ID, a.ID})
			break
		}
	}
	return result
}
func prefixCovers(outer, inner string) bool {
	if outer == "" {
		return true
	}
	if inner == "" {
		return false
	}
	a, _ := netip.ParsePrefix(outer)
	b, _ := netip.ParsePrefix(inner)
	return a.Addr().BitLen() == b.Addr().BitLen() && a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

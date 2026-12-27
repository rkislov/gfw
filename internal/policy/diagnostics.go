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

type Stage struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	State  string `json:"state"`
}
type Diagnosis struct {
	Path       []Stage  `json:"path,omitempty"`
	Tag        uint16   `json:"tag,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	FilterStep int      `json:"filter_step"`
	Action     string   `json:"action"`
	Reason     string   `json:"reason"`
	RuleID     string   `json:"rule_id,omitempty"`
	Steps      []string `json:"steps"`
	Shadows    []Shadow `json:"shadows"`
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
	return DiagnoseWith(c, safety, p, Scenario{})
}

type Scenario struct {
	Application string `json:"application"`
	Category    string `json:"category"`
	Host        string `json:"host"`
	AccessGroup string `json:"access_group"`
}

func DiagnoseWith(c Config, safety *Safety, p Probe, sc Scenario) (Diagnosis, error) {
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
	if !slices.Contains([]string{"input", "forward", "output"}, p.Direction) || !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6", "vrrp", "ospf"}, p.Protocol) {
		return result, fmt.Errorf("неизвестное направление или протокол")
	}
	if p.SourcePort < 0 || p.SourcePort > 65535 || p.DestinationPort < 0 || p.DestinationPort > 65535 ||
		((p.Protocol == "tcp" || p.Protocol == "udp") && (p.SourcePort == 0 || p.DestinationPort == 0)) ||
		((p.Protocol == "icmp" || p.Protocol == "vrrp") && !source.Is4()) || (p.Protocol == "icmpv6" && source.Is4()) {
		return result, fmt.Errorf("проверьте семейство IP и порты 1–65535 для TCP/UDP")
	}
	if p.Direction != "output" && !interfaceName.MatchString(p.Incoming) || p.Direction != "input" && !interfaceName.MatchString(p.Outgoing) {
		return result, fmt.Errorf("укажите интерфейсы для выбранного направления")
	}
	for _, f := range Analyze(c).Findings {
		if f.Kind == "duplicate" || f.Kind == "shadow" {
			result.Shadows = append(result.Shadows, Shadow{f.ID, f.Earlier})
		}
	}
	var translated *NAT
	var app *Stage
	var matched *Rule
	stage := func(name, detail, state string) { result.Path = append(result.Path, Stage{name, detail, state}) }
	finish := func(action, reason, id string) (Diagnosis, error) {
		result.Action, result.Reason, result.RuleID = action, reason, id
		result.FilterStep = len(result.Steps)
		if p.Direction != "output" {
			text := "Назначение без изменений"
			if translated != nil {
				text = result.Steps[0]
			}
			stage("DNAT", text, "pass")
		}
		route := "Локальная доставка"
		if p.Direction != "input" {
			route = "Задан выход " + p.Outgoing
		}
		if matched != nil && matched.Gateway != "" {
			route += " · политика шлюза " + matched.Gateway
		}
		stage("Маршрут", route, "model")
		detail, decision := reason, action
		if app != nil {
			detail = "Правило «" + matched.Name + "»"
			decision = "accept"
		}
		stage("Межсетевой экран", detail, decision)
		if app != nil {
			result.Path = append(result.Path, *app)
		}
		if action == "accept" && matched != nil {
			if matched.Inspection != nil && matched.Inspection.Inspect() {
				stage("Suricata", fmt.Sprintf("NFQUEUE %d · вердикт зависит от трафика", matched.Inspection.Queue()), "runtime")
			}
			if matched.HTTPS != nil {
				stage("HTTPS", "Итог зависит от содержимого и исключений", "runtime")
			}
		}
		if action == "accept" && p.Direction == "forward" && source.Is4() {
			if translated != nil && translated.Hairpin && zoneContains(c, translated.DestinationZone, p.Incoming) && zoneContains(c, translated.DestinationZone, p.Outgoing) {
				result.Steps = append(result.Steps, "Hairpin NAT · подмена источника адресом "+p.Outgoing)
			} else {
				for _, n := range c.NAT {
					if !n.Enabled || n.Type == "dnat" || !zoneContains(c, n.SourceZone, p.Incoming) || !zoneContains(c, n.DestinationZone, p.Outgoing) || !inPrefix(n.Source, source) || !inPrefix(n.Destination, destination) || n.Protocol != "any" && n.Protocol != p.Protocol || n.DestinationPort != 0 && n.DestinationPort != p.DestinationPort {
						continue
					}
					effect := "адрес интерфейса " + p.Outgoing
					if n.Type == "snat" {
						effect = n.TranslatedAddress
					}
					if n.Type == "no_snat" {
						effect = "без изменения источника"
					}
					result.Steps = append(result.Steps, "NAT «"+n.Name+"» · "+effect)
					break
				}
			}
		}
		if action == "accept" && p.Direction == "forward" {
			text := "Источник без изменений"
			if len(result.Steps) > result.FilterStep {
				text = result.Steps[result.FilterStep]
			}
			stage("SNAT", text, "pass")
		}
		return result, nil
	}
	protected := safety != nil && p.Incoming == safety.LANInterface && p.Protocol == "tcp" && p.DestinationPort == safety.ManagementPort
	if source.Is4() && p.Direction != "output" && !protected {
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
			addressMatches(c, r.SourceGroup, r.Source, source) != r.SourceInvert &&
			addressMatches(c, r.DestinationGroup, r.Destination, destination) != r.DestinationInvert && serviceMatches(c, r, p) {
			if r.AccessGroup != "" {
				if sc.AccessGroup == "" {
					return finish("unknown", "Укажите группу портала для проверки правила «"+r.Name+"»", r.ID)
				}
				if sc.AccessGroup != r.AccessGroup {
					continue
				}
			}
			matched = &r
			if r.Limits != nil && !inNetworks(r.Limits.Exemptions, source) {
				return finish("unknown", "Подходит правило «"+r.Name+"», результат зависит от текущих счётчиков лимитов на узле", r.ID)
			}
			reason := "Первое подходящее правило «" + r.Name + "»"
			if r.HTTPS != nil {
				reason += " · HTTPS TCP/443 IPv4, итог зависит от проверки загрузки"
			}
			if r.Inspection != nil {
				if r.Inspection.Inspect() {
					reason += fmt.Sprintf(" · Suricata NFQUEUE %d, итог зависит от проверки трафика", r.Inspection.Queue())
				} else {
					reason += " · без IPS"
				}
			}
			if r.Gateway != "" {
				reason += " · шлюз " + r.Gateway
			}
			if r.L7 != nil {
				action, group, tag := r.L7.Explain(source.String(), destination.String(), sc.Application, sc.Category, sc.Host)
				reason += " · nDPI " + group + " (" + action + ")"
				if tag != 0 {
					reason += fmt.Sprintf(" · метка QoS %d", tag)
				}
				result.Tag = tag
				app = &Stage{"nDPI", group + " · " + action, "pass"}
				if action == "drop" {
					app.State = "drop"
				}
				if action == "unknown" || action == "limit" {
					app.State = "unknown"
				}
				switch action {
				case "unknown":
					return finish("unknown", reason+" · укажите приложение, категорию или имя узла", r.ID)
				case "drop":
					return finish("drop", reason, r.ID)
				case "limit":
					return finish("unknown", reason+" · зависит от текущей скорости", r.ID)
				}
			}
			return finish(r.Action, reason, r.ID)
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

package netconfig

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

type SDWAN struct {
	Strategy  string `json:"strategy"`
	LatencyMS int    `json:"latency_ms,omitempty"`
	JitterMS  int    `json:"jitter_ms,omitempty"`
	Loss      int    `json:"loss_percent,omitempty"`
	MarginMS  int    `json:"margin_ms,omitempty"`
}

func (p SDWAN) Valid(timeout int) bool {
	return (p.Strategy == "latency" || p.Strategy == "balance" && p.MarginMS == 0) &&
		p.LatencyMS >= 0 && p.LatencyMS <= timeout && p.JitterMS >= 0 && p.JitterMS <= timeout &&
		p.Loss >= 0 && p.Loss <= 100 && p.MarginMS >= 0 && p.MarginMS <= timeout
}

func (m *MultiWAN) UsesSDWAN() bool {
	if m != nil {
		for _, g := range m.Groups {
			if g.SDWAN != nil {
				return true
			}
		}
	}
	return false
}

type GatewayGroup struct {
	SDWAN   *SDWAN          `json:"sd_wan,omitempty"`
	Name    string          `json:"name"`
	Family  int             `json:"family"`
	Members []GatewayMember `json:"members"`
}
type GatewayMember struct {
	Interface string `json:"interface"`
	Tier      int    `json:"tier"`
}
type WANPolicy struct {
	Interface   string `json:"interface"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port,omitempty"`
	Group       string `json:"group"`
}

func (w WAN) Family() int {
	if strings.Contains(w.Gateway, ":") {
		return 6
	}
	return 4
}
func (w WAN) Label() string {
	if w.Name != "" {
		return w.Name
	}
	return w.Interface
}
func validWANName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && utf8.RuneCountInString(name) <= 48 && strings.IndexFunc(name, unicode.IsControl) < 0
}
func (m MultiWAN) validatePolicy() error {
	if len(m.Groups) > 16 || len(m.Policies) > 128 || len(m.WANs) > 8 {
		return errors.New("Multi-WAN: допускается до 8 шлюзов, 16 групп и 128 правил")
	}
	interfaces := map[int]map[string]bool{4: {}, 6: {}}
	for _, w := range m.WANs {
		if !validWANName(w.Label()) || w.MaxLoss < 0 || w.MaxLoss > 100 || w.MaxLatency < 0 || w.MaxLatency > m.TimeoutMillis {
			return errors.New("Multi-WAN: проверьте название, порог потерь (0–100%) и задержки (до таймаута)")
		}
		names := interfaces[w.Family()]
		if names[w.Interface] {
			return fmt.Errorf("Multi-WAN: допустим один шлюз IPv%d на %s", w.Family(), w.Interface)
		}
		names[w.Interface] = true
	}
	groups := map[string]int{}
	for _, g := range m.Groups {
		if !validWANName(g.Name) || groups[g.Name] != 0 || len(g.Members) == 0 || len(g.Members) > 8 {
			return errors.New("Multi-WAN: задайте уникальное имя группы и выберите шлюзы")
		}
		if p := g.SDWAN; p != nil {
			if !p.Valid(m.TimeoutMillis) || len(g.Members) < 2 {
				return fmt.Errorf("SD-WAN: в группе %s нужны два канала, корректная стратегия, потери до 100%% и пороги не выше таймаута", g.Name)
			}
		}
		seen := map[string]bool{}
		for _, v := range g.Members {
			if !interfaces[g.Family][v.Interface] || seen[v.Interface] || v.Tier < 1 || v.Tier > 8 {
				return fmt.Errorf("Multi-WAN: проверьте семейство IP, шлюзы и уровни 1–8 группы %s", g.Name)
			}
			seen[v.Interface] = true
		}
		groups[g.Name] = g.Family
	}
	for i, r := range m.Policies {
		family := groups[r.Group]
		if family == 0 || !Name.MatchString(r.Interface) || r.Interface == "lo" || interfaces[family][r.Interface] || r.Port < 0 || r.Port > 65535 || !(r.Protocol == "any" && r.Port == 0 || r.Protocol == "tcp" || r.Protocol == "udp") {
			return fmt.Errorf("Multi-WAN: проверьте входной интерфейс, группу, протокол и порт правила №%d", i+1)
		}
		for _, s := range []string{r.Source, r.Destination} {
			if s == "" {
				continue
			}
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Is4() != (family == 4) {
				return fmt.Errorf("Multi-WAN: укажите сеть IPv%d в формате CIDR без битов хоста в правиле №%d", family, i+1)
			}
		}
	}
	return nil
}

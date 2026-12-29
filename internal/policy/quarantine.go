package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Quarantine is opt-in. The kernel enforces the deadline even if gfwd stops.
type Quarantine struct {
	Minutes    int      `json:"minutes"`
	Auto       bool     `json:"auto"`
	Severity   int      `json:"severity"`
	Exceptions []string `json:"exceptions"`
}

func (c Config) WANPort(name string) bool {
	for _, z := range c.Zones {
		if z.Kind == "wan" && slices.Contains(z.Interfaces, name) {
			return true
		}
	}
	return false
}
func (q Quarantine) Accepts(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	for _, ex := range q.Exceptions {
		p, err := netip.ParsePrefix(ex)
		if err != nil || p.Contains(a) {
			return false
		}
	}
	return true
}
func (c Config) validateQuarantine() error {
	q := c.Quarantine
	if q == nil {
		return nil
	}
	if q.Minutes < 1 || q.Minutes > 1440 || q.Severity < 1 || q.Severity > 3 || len(q.Exceptions) > 256 {
		return errors.New("карантин требует срок 1–1440 минут, важность 1–3 и до 256 исключений")
	}
	for _, ex := range q.Exceptions {
		p, err := netip.ParsePrefix(ex)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errors.New("проверьте CIDR исключений карантина")
		}
	}
	if c.Flowtable != nil && c.FlowRuleCount() > 0 {
		return errors.New("перед включением карантина отключите ускорение транзита в правилах")
	}
	for _, z := range c.Zones {
		if z.Kind == "wan" && len(z.Interfaces) > 0 {
			return nil
		}
	}
	return errors.New("для карантина назначьте интерфейс зоне WAN")
}
func (c Config) emitQuarantine(b *strings.Builder, s *Safety, revision *int64) {
	if c.Quarantine == nil {
		return
	}
	for _, z := range c.Zones {
		if z.Kind != "wan" || len(z.Interfaces) == 0 {
			continue
		}
		match := zoneMatch("iifname", z.ID)
		if s != nil {
			match += fmt.Sprintf(" iifname != %q", s.LANInterface)
		}
		for i, family := range []string{"ip", "ip6"} {
			guard := fmt.Sprintf("%s %s saddr @gfw_tmp%d", match, family, 4+2*i)
			fmt.Fprintf(b, "    %s counter drop comment %q\n", c.auditDrop(guard, revision, "forward", "@quarantine"), "gfw:quarantine")
		}
	}
}

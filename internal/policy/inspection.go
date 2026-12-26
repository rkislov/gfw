package policy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/rkislov/gfw/internal/inspection"
)

func validateInspection(c Config, r Rule) error {
	if r.HTTPS != nil {
		return validateHTTPS(c, r)
	}
	p := r.Inspection
	if p == nil {
		return nil
	}
	if p.ID() == 0 {
		return errors.New("неизвестное действие Suricata или файловых IOC")
	}
	if !c.Stateful || r.Chain != "forward" || r.Action != "accept" {
		return errors.New("проверка Suricata по правилу доступна только для разрешённого транзита с отслеживанием соединений")
	}
	if r.FastPath {
		return errors.New("для настройки проверки Suricata отключите ускорение правила")
	}
	if p.Files != "off" {
		proto := r.Protocol
		for _, svc := range c.ServiceGroups {
			if r.Service != "" && svc.ID == r.Service {
				proto = svc.Protocol
				break
			}
		}
		if proto != "any" && proto != "tcp" && proto != "tcp_udp" {
			return errors.New("проверка файлов HTTP требует TCP")
		}
	}
	return nil
}

// InspectionProfiles returns only enabled overrides. The nil rule profile
// preserves both the old generation hash and the interface inspection path.
func (c *Config) InspectionProfiles() []inspection.Profile {
	var out []inspection.Profile
	if c != nil {
		for _, r := range c.Rules {
			if r.Enabled && r.Inspection != nil && !slices.Contains(out, *r.Inspection) {
				out = append(out, *r.Inspection)
			}
		}
	}
	return out
}

// Keep the full 48-bit generation (or schedule digest) and high 64 external
// bits. 0x4746 and 0x4747 remain the ordinary and flowtable namespaces.
func inspectionTag(tag string, p inspection.Profile) string {
	return fmt.Sprintf("0x%04x", 0x4750+p.ID()) + tag[6:]
}

func InspectionMatch(p inspection.Profile) string {
	return "ct label & " + labelMask(48, 63) + " == " + labelValue(inspectionTag("0x0000000000000000", p))
}

// Earlier agents would silently ignore negated selectors and inspection.
func (c *Config) RequiresRuleV20() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.Inspection != nil || r.SourceInvert || r.DestinationInvert {
				return true
			}
		}
	}
	return false
}

package policy

import (
	"fmt"
	"strings"
)

// StaticTransit expands the address/service dimensions of a validated policy
// for ordered ACL backends. Never return a partial policy on overflow.
func (c Config) StaticTransit(limit int) ([]Rule, error) {
	addresses := func(id, direct string) ([]string, error) {
		if id == "" {
			return []string{direct}, nil
		}
		for _, g := range c.AddressGroups {
			if g.ID == id && g.Family == "ipv4" && len(g.Sources) == 0 && len(g.Networks) > 0 {
				return g.Networks, nil
			}
		}
		return nil, fmt.Errorf("группа %s должна содержать только статические сети IPv4", id)
	}
	var out []Rule
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		if r.SourceInvert || r.DestinationInvert {
			return nil, fmt.Errorf("%s: инверсия адресов требует Linux", r.ID)
		}
		sources, err := addresses(r.SourceGroup, r.Source)
		if err != nil {
			return nil, err
		}
		targets, err := addresses(r.DestinationGroup, r.Destination)
		if err != nil {
			return nil, err
		}
		add := func(proto string, first, last int) error {
			for port := first; port <= last; port++ {
				for _, src := range sources {
					for _, dst := range targets {
						if len(out) >= limit {
							return fmt.Errorf("%s: после раскрытия групп превышен предел в %d правил", r.ID, limit)
						}
						v := r
						v.Source, v.Destination, v.Protocol, v.DestinationPort = src, dst, proto, port
						v.SourceGroup, v.DestinationGroup, v.Service = "", "", ""
						out = append(out, v)
					}
				}
			}
			return nil
		}
		if r.Service == "" {
			if err := add(r.Protocol, r.DestinationPort, r.DestinationPort); err != nil {
				return nil, err
			}
			continue
		}
		before := len(out)
		for _, g := range c.ServiceGroups {
			if g.ID != r.Service {
				continue
			}
			for _, ports := range servicePorts(g) {
				first, last, e := portRange(ports)
				if e != nil {
					return nil, e
				}
				for _, proto := range strings.Split(g.Protocol, "_") {
					if e := add(proto, first, last); e != nil {
						return nil, e
					}
				}
			}
			break
		}
		if len(out) == before {
			return nil, fmt.Errorf("нет портов сервиса %s", r.Service)
		}
	}
	return out, nil
}

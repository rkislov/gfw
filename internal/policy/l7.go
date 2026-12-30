package policy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/l7"
)

func validateL7(c Config, r Rule) error {
	if r.L7 == nil {
		return nil
	}
	if !c.Stateful || r.Chain != "forward" || r.Action != "accept" || r.FastPath || r.HTTPS != nil {
		return errors.New("L7 доступен для разрешённого транзита со stateful без FastPath и перенаправления HTTPS")
	}
	proto := r.Protocol
	for _, s := range c.ServiceGroups {
		if r.Service != "" && s.ID == r.Service {
			proto = s.Protocol
		}
	}
	switch proto {
	case "tcp", "udp", "tcp_udp", "any":
	default:
		return errors.New("L7 проверяет только TCP и UDP")
	}
	return r.L7.Validate()
}
func (c *Config) L7Bindings(s Safety, revision int64) map[uint64]l7.Binding {
	out := map[uint64]l7.Binding{}
	if c == nil {
		return out
	}
	var tag string
	for _, r := range c.Rules {
		if !r.Enabled || r.L7 == nil {
			continue
		}
		if tag == "" {
			tag = generation(Canonical(*c), &s)
		}
		k, _ := strconv.ParseUint(scheduleTag(tag, r), 0, 64)
		out[k] = l7.Binding{AuditTickets: c.AuditTickets, ID: r.ID, Revision: revision, Policy: r.L7}
	}
	return out
}
func emitL7(b *strings.Builder, c Config, tag string) {
	started := false
	for _, r := range c.Rules {
		if !r.Enabled || r.L7 == nil {
			continue
		}
		if !started {
			b.WriteString("  chain applications {\n    type filter hook forward priority 5; policy accept;\n")
			started = true
		}
		fmt.Fprintf(b, "    meta l4proto { tcp, udp } ct label & %s == %s counter queue num %d comment %q\n", labelMask(0, 63), labelValue(scheduleTag(tag, r)), l7.Queue, "gfw:l7:"+r.ID)
	}
	if started {
		b.WriteString("  }\n")
	}
}

func (c *Config) HasL7() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.L7 != nil {
				return true
			}
		}
	}
	return false
}

func (c *Config) HasL7Hosts() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.L7 != nil {
				for _, g := range r.L7.Groups {
					if len(g.HostSuffixes) > 0 {
						return true
					}
				}
			}
		}
	}
	return false
}

package agent

import (
	"fmt"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/xdpguard"
	"net/netip"
	"slices"
)

// PathProbe is read-only. The full XDP projection stays in the agent.
type PathProbe struct {
	Packet policy.Probe `json:"packet"`
	Tag    uint16       `json:"tag"`
}
type PathContext struct {
	XDP   string `json:"xdp"`
	Drop  bool   `json:"drop"`
	Queue string `json:"queue"`
}

func xdpMatch(c xdpguard.Config, p policy.Probe) string {
	matches := func(ip netip.Addr, nets []string) bool {
		for _, s := range nets {
			if n, e := netip.ParsePrefix(s); e == nil {
				if n.Contains(ip) {
					return true
				}
			} else if s == ip.String() {
				return true
			}
		}
		return false
	}
	for i, raw := range []string{p.Source, p.Destination} {
		if i == 0 && c.Match == "destination" || i == 1 && c.Match == "source" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if matches(ip, c.Block) {
			return "Ручная блокировка · " + raw
		}
		if c.Feed != nil && !matches(ip, c.Feed.Exceptions) && matches(ip, c.Feed.Values) {
			return "Security Feed · " + raw
		}
	}
	return ""
}

func (m *Manager) packetPath(q PathProbe) PathContext {
	p := q.Packet
	var out PathContext
	m.mu.Lock()
	cfg := m.xdpConfig()
	pending := m.j.Pending != nil
	qcfg := m.networkConfig().QoS
	available := m.xdp != nil && m.xdpError == ""
	if !pending && available && slices.Contains(cfg.Interfaces, p.Incoming) {
		ports, err := m.xdp.Ports()
		available = err == nil && slices.ContainsFunc(ports, func(v xdpguard.Port) bool { return v.Name == p.Incoming })
	}
	m.mu.Unlock()
	if pending {
		return PathContext{XDP: "Изменения ожидают подтверждения", Queue: "Изменения ожидают подтверждения"}
	}
	if !slices.Contains(cfg.Interfaces, p.Incoming) {
		out.XDP = "Нет профиля на " + p.Incoming
	} else if available {
		out.XDP = xdpMatch(cfg, p)
		out.Drop = out.XDP != ""
		if !out.Drop {
			out.XDP = "Нет совпадения в профиле " + p.Incoming
		}
	}
	out.Queue = "Нет настроенных классов на " + p.Outgoing
	if qcfg != nil {
		for _, iface := range qcfg.Interfaces {
			if iface.Name != p.Outgoing {
				continue
			}
			out.Queue = "Выбор по фильтрам L3/L4 после NAT или класс по умолчанию"
			for _, cl := range iface.Classes {
				if q.Tag != 0 && cl.L7Tag == q.Tag {
					out.Queue = fmt.Sprintf("%s · %s · метка %d · до %d бит/с", p.Outgoing, cl.Name, q.Tag, cl.MaxRate)
					break
				}
			}
		}
	}
	return out
}

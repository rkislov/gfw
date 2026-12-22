package agent

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/monitor"
)

type MonitorState struct {
	Checks      []monitor.Check `json:"checks"`
	Pending     bool            `json:"pending"`
	Collector   bool            `json:"collector"`
	AutoET      bool            `json:"auto_et"`
	AutoIOC     bool            `json:"auto_ioc"`
	Hours       int             `json:"hours"`
	IDSRevision int64           `json:"ids_revision"`
}
type RestartRequest struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Manual   bool   `json:"manual"`
}

func registerMonitor(mux *http.ServeMux, m *Manager) {
	if m == nil {
		return
	}
	mux.HandleFunc("GET /v1/monitor", func(w http.ResponseWriter, r *http.Request) {
		s := m.monitorState()
		if sample, err := metrics.Read(); err == nil {
			for _, i := range sample.Interfaces {
				if i.Name != "lo" {
					s.Checks = append(s.Checks, monitor.Loss("nic-"+i.Name, "Интерфейс "+i.Name, i.Drops))
				}
			}
		}
		jsonResponse(w, 200, s)
	})
	mux.HandleFunc("POST /v1/monitor/restart", func(w http.ResponseWriter, r *http.Request) {
		var in RestartRequest
		if jsonRequest(w, r, &in) != nil || in.Revision < 1 || (in.ID != "services" && in.ID != "ids") {
			jsonResponse(w, 400, map[string]string{"error": "Недопустимая служба или ревизия"})
			return
		}
		if err := m.restartMonitored(in); err != nil {
			jsonResponse(w, 409, map[string]string{"error": "Служба недоступна, конфигурация изменилась или действие отклонено"})
			return
		}
		jsonResponse(w, 200, map[string]bool{"ok": true})
	})
}
func (m *Manager) monitorState() MonitorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := MonitorState{Pending: m.stopping || m.j.Pending != nil, Collector: m.traffic != nil}
	if s.Pending {
		return s
	}
	add := func(id, name string, active, healthy bool, detail string, rev int64, restart bool) {
		c := monitor.Probe(id, name, active, healthy, detail)
		c.Revision = rev
		c.Restart = active && restart
		s.Checks = append(s.Checks, c)
	}
	sc := m.servicesConfig()
	active := sc.DNS.Enabled || sc.DHCP.Enabled
	ok := active && m.services != nil && m.services.Verify(sc) == nil
	detail := "DNS и DHCP"
	if !sc.DNS.Enabled {
		detail = "Только DHCP"
	} else if !sc.DHCP.Enabled {
		detail = "Только DNS"
	}
	if active && !ok {
		detail += " · сбой службы"
	}
	add("services", "GoDNS / GoDHCP", active, ok, detail, m.j.ServicesRevision, m.services != nil)
	ic := m.idsConfig()
	s.AutoET, s.AutoIOC, s.Hours, s.IDSRevision = ic.Enabled && ic.AutoET, ic.Enabled && ic.AutoIOC, ic.Hours, m.j.IDSRevision
	ok = ic.Enabled && m.ids != nil && m.ids.Verify(ic) == nil
	detail = "Пассивный IDS"
	intact := true
	if ic.Inline() {
		detail = "IPS · " + ic.FailurePolicy
		intact = m.queueIntact()
		ok = ok && intact
	}
	if !ok {
		detail = "Сенсор или очередь недоступны"
	}
	if !intact {
		detail = "Изменены правила NFQUEUE. Перезапуск заблокирован"
	}
	add("ids", "Suricata", ic.Enabled, ok, detail, m.j.IDSRevision, m.ids != nil && intact)
	if ic.Enabled && m.ids != nil {
		st := m.ids.Status()
		s.Checks = append(s.Checks, monitor.Loss("eve", "События Suricata", st.Dropped))
		if q := st.Queue; q != nil {
			s.Checks = append(s.Checks, monitor.Loss("nfqueue", "NFQUEUE", q.UserDropped+q.KernelDropped))
		}
	}
	wg := m.wireGuardConfig()
	active = false
	for _, t := range wg.Tunnels {
		active = active || t.Enabled
	}
	add("wireguard", "WireGuard", active, active && m.wireguard != nil && m.wireguard.Verify(wg) == nil, "Интерфейсы туннелей", 0, false)
	ov := m.openVPNConfig()
	active = false
	for _, t := range ov.Instances {
		active = active || t.Enabled
	}
	add("openvpn", "OpenVPN", active, active && m.openvpn != nil && m.openvpn.Verify(ov) == nil, "Контроль процессов агентом", 0, false)
	ip := m.ipsecConfig()
	active = false
	for _, t := range ip.Tunnels {
		active = active || t.Enabled
	}
	add("ipsec", "IPsec", active, active && m.ipsec != nil && m.ipsec.Verify(ip) == nil, "Контроль IKE агентом", 0, false)
	x := m.xdpConfig()
	active = len(x.Interfaces) > 0
	add("xdp", "XDP", active, active && m.verifyXDP(x) == nil, fmt.Sprintf("Интерфейсов · %d", len(x.Interfaces)), 0, false)
	return s
}

// Do not replace firewall rules or change the configured IPS failure mode.
func (m *Manager) queueIntact() bool {
	if m.ips == nil || m.ipsConfirmed == nil || !m.ipsConfirmed.Exists {
		return false
	}
	live, e := m.ips.Snapshot()
	return e == nil && live == *m.ipsConfirmed
}
func (m *Manager) restartMonitored(in RestartRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping || m.j.Pending != nil || in.Revision < 1 {
		return ErrConflict
	}
	switch in.ID {
	case "services":
		c := m.servicesConfig()
		if m.services == nil || in.Revision != m.j.ServicesRevision || (!c.DNS.Enabled && !c.DHCP.Enabled) || m.serviceSafety(c) != nil {
			return ErrConflict
		}
		if !in.Manual && m.services.Verify(c) == nil {
			return nil
		}
		return m.restartConfirmedServices()
	case "ids":
		c := m.idsConfig()
		if m.ids == nil || in.Revision != m.j.IDSRevision || !c.Enabled || c.Inline() && !m.queueIntact() {
			return ErrConflict
		}
		if !in.Manual && m.ids.Verify(c) == nil {
			return nil
		}
		if err := m.restoreIDS(c); err != nil {
			return err
		}
		return m.ids.Verify(c)
	}
	return errors.New("unknown service")
}

package agent

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/xdpguard"
)

type MonitorState struct {
	Routing            *netconfig.RoutingStatus `json:"routing,omitempty"`
	VIP                string                   `json:"vip,omitempty"`
	VRID               int                      `json:"vrid,omitempty"`
	WAN                []WANStatus              `json:"wan,omitempty"`
	Master             *bool                    `json:"master,omitempty"`
	EVEDrops, NFQDrops *uint64

	ETSource string `json:"et_source,omitempty"`
	ETRules  int    `json:"et_rules,omitempty"`
	IOCFiles int    `json:"ioc_files,omitempty"`

	WANEvents   []monitor.Event `json:"wan_events,omitempty"`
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
		if !s.Pending {
			n := m.NetworkState()
			if c := n.Confirmed.FRR; c != nil && c.Enabled && n.Pending == nil {
				status := netconfig.RoutingReport(r.Context(), n.Confirmed.Advanced, "", "")
				s.Routing = &status
				s.Checks = append(s.Checks, monitor.Probe("frr", "FRRouting", true, status.Running, status.Error))
				if len(c.Peers) > 0 && !status.Standby {
					s.Checks = append(s.Checks, monitor.Probe("bgp", "Соседи BGP", true, status.Up == len(c.Peers) && status.Error == "", fmt.Sprintf("Установлено %d из %d", status.Up, len(c.Peers))))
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
	if s.Pending && (m.stopping || m.j.Pending.Record.Kind != "firewall") {
		return s
	}
	add := func(id, name string, active, healthy bool, detail string, rev int64, restart bool) {
		c := monitor.Probe(id, name, active, healthy, detail)
		c.Revision = rev
		c.Restart = active && restart
		s.Checks = append(s.Checks, c)
	}
	if cfg := m.j.NetworkConfirmed; cfg != nil && cfg.VRRP != nil {
		s.VIP = cfg.VRRP.VIP
		s.VRID = cfg.VRRP.ID
		healthy, master, detail := cfg.VRRP.VRRPState()
		if healthy {
			s.Master = &master
		}
		add("vrrp", "Отказоустойчивость VRRP", true, healthy, detail, m.j.NetworkRevision, false)
	}
	// Recheck ownership before an HA import is confirmed. Do not restart services during a trial.
	if s.Pending {
		return s
	}
	if fw := m.j.FirewallConfig; fw != nil && fw.PacketAudit {
		ready := m.traffic.AuditReady()
		detail := "Обработчик недоступен. Транзит закрыт"
		if m.traffic != nil {
			a := m.traffic.PacketAuditStats()
			if a.VPPEgress != 0 || a.VPPErrors != 0 {
				s.Checks = append(s.Checks, monitor.Loss("audit-vpp", "Ошибки записи на выходе VPP", a.VPPErrors))
			}
			if ready {
				detail = fmt.Sprintf("На диске за время работы · %d прямых и %d ответных", a.Original, a.Reply)
			}
			s.Checks = append(s.Checks, monitor.Loss("audit-queue", "NFQUEUE аудита", a.KernelDrops), monitor.Loss("audit-rejected", "Пакеты без фиксации в журнале", a.Rejected), monitor.Loss("audit-errors", "Ошибки обработчика аудита", a.Errors))
		}
		add("packet-audit", "Аудит транзитных пакетов", true, ready, detail, 0, false)
	}
	s.WAN = slices.Clone(m.wanStatus)
	s.WANEvents = slices.Clone(m.wanEvents)
	if len(m.wanStatus) > 0 || m.wanError != "" {
		add("wan-routing", "Маршрутизация Multi-WAN", true, m.wanError == "", m.wanError, m.j.NetworkRevision, false)
		for _, w := range m.wanStatus {
			check := monitor.Probe("gateway/"+w.Interface+"/"+w.Gateway, "Шлюз "+w.Name, true, w.State != "down", wanDetail(w))
			if w.State == "checking" || w.State == "degraded" {
				check.State = "unknown"
			}
			s.Checks = append(s.Checks, check)
		}
	}
	if cfg := m.j.NetworkConfirmed; cfg != nil {
		s.Checks = append(s.Checks, sdwanChecks(cfg.MultiWAN, m.wanStatus)...)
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
	if ic.ET != nil {
		s.ETSource = ic.ET.Source
		s.ETRules = ic.ET.Count
	}
	s.IOCFiles = ic.FileIOC.Count()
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
		dropped := uint64(st.Dropped)
		s.EVEDrops = &dropped
		s.Checks = append(s.Checks, monitor.Loss("eve", "События Suricata", st.Dropped))
		if q := st.Queue; q != nil {
			kernel, user := q.KernelDropped, q.UserDropped
			for _, profile := range st.Inspections {
				if stats := profile.Stats; stats != nil {
					kernel += stats.KernelDropped
					user += stats.UserDropped
				}
			}
			total := uint64(user) + uint64(kernel)
			s.NFQDrops = &total
			s.Checks = append(s.Checks, monitor.Loss("nfqueue", "NFQUEUE", user+kernel))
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
	verified := active && m.verifyXDP(x) == nil
	add("xdp", "XDP", active, verified, fmt.Sprintf("Интерфейсов · %d", len(x.Interfaces)), 0, false)
	s.Checks = append(s.Checks, m.nicChecks(x, verified)...)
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

func virtioOverlap(stats map[string]uint64, rx uint64) *uint64 {
	total, ok := stats["rx_drops"]
	xdp, found := stats["rx_xdp_drops"]
	if !ok || !found || xdp > total || total > rx {
		return nil
	}
	return &xdp
}

func interfaceChecks(cfg xdpguard.Config, ports []xdpguard.Port) []monitor.Check {
	links, err := net.Interfaces()
	if err != nil {
		return nil
	}
	indices := map[string]int{}
	for _, link := range links {
		indices[link.Name] = link.Index
	}
	sample, err := metrics.Read()
	if err != nil {
		return nil
	}
	var checks []monitor.Check
	for _, i := range sample.Interfaces {
		if i.Name == "lo" || indices[i.Name] == 0 {
			continue
		}
		n := monitor.NIC{Index: indices[i.Name], RX: i.RXDrops, TX: i.TXDrops}
		for _, p := range ports {
			if p.Name != i.Name || p.IfIndex != n.Index || p.ProgramID == 0 || !slices.Contains(cfg.Interfaces, p.Name) {
				continue
			}
			n.Program, n.Feed, n.Manual = p.ProgramID, p.FeedDrops, p.ManualDrops
			if cfg.Mode == "native" {
				n.DriverXDP = driverXDP(i.Name, n.RX)
			}
			break
		}
		checks = append(checks, monitor.Interface(i.Name, n))
	}
	return checks
}

// The BPF map and kernel NIC stats are read separately. Retry a sample
// crossed by a policy drop, but bound the work under continuous load.
// Called under the manager lock so the agent cannot swap profiles mid-read.
func (m *Manager) nicChecks(cfg xdpguard.Config, verified bool) []monitor.Check {
	if !verified {
		return interfaceChecks(cfg, nil)
	}
	ports, err := m.xdp.Ports()
	if err != nil {
		return interfaceChecks(cfg, nil)
	}
	for attempt := 0; ; attempt++ {
		checks := interfaceChecks(cfg, ports)
		if attempt == 2 || cfg.Mode != "native" {
			return checks
		}
		after, err := m.xdp.Ports()
		if err != nil || sameDropCounts(ports, after) {
			return checks
		}
		ports = after
	}
}

func sameDropCounts(a, b []xdpguard.Port) bool {
	if len(a) != len(b) {
		return false
	}
	for _, p := range a {
		if !slices.ContainsFunc(b, func(q xdpguard.Port) bool {
			return p.IfIndex == q.IfIndex && p.ProgramID == q.ProgramID && p.ManualDrops == q.ManualDrops && p.FeedDrops == q.FeedDrops
		}) {
			return false
		}
	}
	return true
}

func wanDetail(w WANStatus) string {
	state := w.Error
	if state == "" {
		state = fmt.Sprintf("%.1f мс", w.LatencyMS)
	}
	return fmt.Sprintf("%s · %s · %s · потери TCP %.1f%%", w.Interface, w.Gateway, state, w.Loss)
}

// Preserve short failovers between polls. The monitor persists its cursor
// together with the delivery queue, allowing retries without duplicate alerts.
func (m *Manager) recordWANChanges(before []WANStatus) {
	var active []string
	for _, w := range m.wanStatus {
		if w.Active {
			active = append(active, w.Interface)
		}
	}
	path := strings.Join(active, ", ")
	if path == "" {
		path = "нет доступных каналов"
	}
	for i, w := range m.wanStatus {
		wasDown := i < len(before) && before[i].State == "down"
		if wasDown == (w.State == "down") {
			continue
		}
		kind := "incident"
		if wasDown {
			kind = "recovered"
		}
		at := m.now().UTC()
		id := at.UnixNano()
		if n := len(m.wanEvents); n > 0 {
			id = max(id, m.wanEvents[n-1].ID+1)
		}
		m.wanEvents = append(m.wanEvents, monitor.Event{ID: id, At: at, Kind: kind, Name: "Шлюз " + w.Name, Detail: wanDetail(w) + " · Выход по умолчанию — " + path})
		if len(m.wanEvents) > 128 {
			m.wanEvents = m.wanEvents[1:]
		}
	}
}

func sdwanChecks(cfg *netconfig.MultiWAN, status []WANStatus) []monitor.Check {
	if !cfg.UsesSDWAN() || !cfg.Enabled {
		return nil
	}
	var result []monitor.Check
	for _, g := range cfg.Groups {
		if g.SDWAN == nil {
			continue
		}
		var active []string
		warming := false
		for _, w := range status {
			if slices.Contains(w.Groups, g.Name) {
				active = append(active, w.Interface)
			}
			if slices.Contains(w.Excluded, g.Name) && w.Samples < cfg.RecoveryCount || w.State == "checking" && slices.ContainsFunc(g.Members, func(m netconfig.GatewayMember) bool { return m.Interface == w.Interface }) {
				warming = true
			}
		}
		id := "sdwan/" + g.Name
		c := monitor.Probe(id, "SD-WAN · "+g.Name, true, len(active) > 0, "Нет доступных каналов в пределах SLA")
		if len(active) > 0 {
			c.Detail = "Активны · " + strings.Join(active, ", ")
		} else if warming {
			c.State = "unknown"
			c.Detail = "Ожидание первых замеров"
		}
		result = append(result, c)
	}
	return result
}

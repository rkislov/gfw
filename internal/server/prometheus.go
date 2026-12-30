package server

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/netdiag"
	"github.com/rkislov/gfw/internal/promexport"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
)

// Keep slow data on the existing monitor cadence. No secrets, error text,
// subscriber identifiers, request addresses or source URLs become labels.
type monitorMetrics struct {
	vpn                        []netdiag.VPN
	vpnOK, certsOK, clickhouse bool
	expiring                   int
	ackFailures                uint64
	nearest, lastWrite         time.Time

	sampled               time.Time
	agent                 agent.MonitorState
	checks                []monitor.Check
	collector             *traffic.Status
	feed                  store.FeedStatus
	subscribed, feedReady bool
	feedHours             int
	sources               []store.SourceStatus
	update                idsUpdate
}

type exposition map[string][]string

func (e exposition) set(name string, n any, labels ...string) {
	switch v := n.(type) {
	case bool:
		n = 0
		if v {
			n = 1
		}
	case time.Time:
		n = max(0, v.Unix())
	}
	var b strings.Builder
	b.WriteString("gfw_" + name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i := 0; i < len(labels); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(labels[i] + "=" + strconv.Quote(labels[i+1]))
		}
		b.WriteByte('}')
	}
	fmt.Fprintf(&b, " %v\n", n)
	e[name] = append(e[name], b.String())
}
func (e exposition) render() []byte {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(e)) {
		kind := "gauge"
		if strings.HasSuffix(name, "_total") {
			kind = "counter"
		}
		fmt.Fprintf(&b, "# TYPE gfw_%s %s\n", name, kind)
		for _, line := range e[name] {
			b.WriteString(line)
		}
	}
	return []byte(b.String())
}
func (e exposition) host(m metrics.Sample) {
	e.set("dataplane_up", m.Transit != nil)
	if v := m.Transit; v != nil {
		e.set("dataplane_confirmed", v.Confirmed, "engine", v.Engine)
		for _, p := range v.Ports {
			for k, x := range map[string]uint64{"receive_packets": p.RX, "transmit_packets": p.TX, "receive_bytes": p.RXBytes, "transmit_bytes": p.TXBytes, "drops": p.Drops, "receive_errors": p.RXErrors, "transmit_errors": p.TXErrors} {
				e.set("dataplane_"+k+"_total", x, "engine", v.Engine, "port", p.Name)
			}
		}
	}
	e.set("uptime_seconds", float64(m.UptimeMS)/1000)
	e.set("memory_bytes", m.MemoryTotal)
	e.set("memory_available_bytes", m.MemoryAvailable)
	e.set("cpu_ticks_total", m.CPU.Total)
	e.set("cpu_idle_ticks_total", m.CPU.Idle)
	for _, port := range m.Interfaces {
		e.set("interface_receive_bytes_total", port.RX, "interface", port.Name)
		e.set("interface_transmit_bytes_total", port.TX, "interface", port.Name)
		e.set("interface_receive_drops_total", port.RXDrops, "interface", port.Name)
		e.set("interface_transmit_drops_total", port.TXDrops, "interface", port.Name)
	}
	x := m.XDP
	e.set("xdp_attached", x != nil && len(x.Ports) > 0)
	if x == nil {
		return
	}
	e.set("xdp_error", x.Error != "")
	e.set("xdp_pending", x.Pending)
	for _, p := range x.Ports {
		e.set("xdp_program_id", p.Program, "interface", p.Name)
		e.set("xdp_passed_packets_total", p.Passed, "interface", p.Name)
		e.set("xdp_dropped_packets_total", p.Feed, "interface", p.Name, "reason", "feed")
		e.set("xdp_dropped_packets_total", p.Manual, "interface", p.Name, "reason", "manual")
	}
}
func (e exposition) repositories(s *monitorMetrics, now time.Time) {
	f := s.feed
	attempt, _ := time.Parse(time.RFC3339Nano, f.AttemptAt)
	success, _ := time.Parse(time.RFC3339Nano, f.SuccessAt)
	e.set("ioc_feed_configured", s.subscribed)
	e.set("ioc_feed_readable", s.feedReady)
	e.set("ioc_feed_last_attempt_timestamp_seconds", attempt)
	e.set("ioc_feed_last_success_timestamp_seconds", success)
	e.set("ioc_feed_last_attempt_failed", f.Error != "")
	e.set("ioc_feed_interval_seconds", s.feedHours*3600)
	fresh := !success.IsZero() && now.Sub(success) < time.Duration(max(24, 2*s.feedHours))*time.Hour
	e.set("ioc_feed_fresh", fresh && s.feedReady)
	for _, name := range []string{"ips.txt", "domains.txt", "iocs.json"} {
		count := 0
		for _, v := range f.Entries {
			if v.Name == name {
				count = v.Count
			}
		}
		e.set("ioc_repository_entries", count, "repository", name)
		e.set("ioc_repository_up", s.subscribed && s.feedReady && count > 0 && fresh && f.Error == "", "repository", name)
	}
	for _, v := range s.sources {
		// Group and source names may contain URLs or confidential inventory.
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{v.Group, v.Family, v.Kind, v.Name}, "\x00"))))[:16]
		e.set("address_source_last_success_timestamp_seconds", v.Success, "source", key)
		e.set("address_source_last_attempt_timestamp_seconds", v.Attempt, "source", key)
		e.set("address_source_error", v.Error != "", "source", key)
	}
	a := s.agent
	if a.IDSRevision > 0 && !a.Pending {
		e.set("suricata_file_ioc_hashes", a.IOCFiles)
		e.set("suricata_file_ioc_auto", a.AutoIOC)
		e.set("suricata_et_auto", a.AutoET)
		if a.ETSource == "et-open" || a.ETSource == "et-pro" {
			e.set("suricata_et_rules", a.ETRules, "source", a.ETSource)
		}
		if s.update.IOC.Checked {
			e.set("suricata_file_ioc_checked_timestamp_seconds", s.update.At)
		}
		if s.update.ET.Checked {
			e.set("suricata_et_checked_timestamp_seconds", s.update.At)
		}
	}
}
func (e exposition) health(s *monitorMetrics, now time.Time) {
	fresh := s != nil && now.Sub(s.sampled) < 90*time.Second
	e.set("monitor_up", fresh)
	if !fresh {
		return
	}
	e.set("monitor_checked_timestamp_seconds", s.sampled)
	for _, check := range s.checks {
		switch check.ID {
		case "wireguard", "openvpn", "ipsec", "vrrp", "wan-routing", "agent", "services", "ids", "nfqueue", "et", "ioc", "feed", "eve", "queue", "collector", "conntrack", "nflog", "clickhouse", "siem", "fess", "xdp", "cert":
			e.set("service_enabled", check.State != "off", "service", check.ID)
			e.set("service_up", check.State == "ok", "service", check.ID)
		}
	}
	if t := s.collector; t != nil {
		e.set("traffic_received_total", t.ConntrackReceived, "source", "conntrack")
		e.set("traffic_received_total", t.NFLOGReceived, "source", "nflog")
		e.set("traffic_lost_total", t.Lost)
		e.set("traffic_evicted_total", t.Evicted)
		a := t.Audit
		e.set("audit_ready", a.Ready)
		e.set("audit_reloads_total", a.Reloads)
		e.set("audit_committed_total", a.Original, "direction", "original")
		e.set("audit_committed_total", a.Reply, "direction", "reply")
		e.set("audit_rejected_total", a.Rejected)
		e.set("audit_kernel_drops_total", a.KernelDrops)
		e.set("audit_errors_total", a.Errors)
		e.set("audit_nfqueue_messages_total", a.QueueSeen)
		e.set("audit_nfqueue_sequence_breaks_total", a.QueueBreaks)
		e.set("audit_nfqueue_gso_total", a.GSO)
		if t.DiskFree != nil {
			e.set("traffic_queue_disk_free_bytes", *t.DiskFree)
		}
		e.set("vpp_egress_committed_total", a.VPPEgress)
		e.set("vpp_egress_errors_total", a.VPPErrors)
		e.set("vpp_policy_denied_total", a.VPPDenied)
		e.set("vpp_ring_frames_total", a.RingFrames)
		e.set("vpp_ring_rows_total", a.RingRows)
		for _, id := range slices.Sorted(maps.Keys(t.WorkerQueues)) {
			q := t.WorkerQueues[id]
			e.set("vpp_worker_queue_events", q.Rows, "worker", strconv.Itoa(id))
			e.set("vpp_worker_queue_bytes", q.Bytes, "worker", strconv.Itoa(id))
		}
		for _, id := range slices.Sorted(maps.Keys(a.Workers)) {
			e.set("vpp_worker_observations_total", a.Workers[id], "worker", strconv.Itoa(id))
		}
		e.set("traffic_nflog_loss_signals_total", t.NFLOGLoss)
		e.set("traffic_conntrack_loss_signals_total", t.ConntrackLoss)
		e.set("traffic_queue_outage_5m_events", t.OutageRows)
		e.set("traffic_queue_outage_5m_bytes", t.OutageBytes)
		e.set("traffic_queue_capacity", t.Capacity)
		e.set("traffic_queue_events", t.Queued)
		e.set("traffic_queue_disk_limit_bytes", int64(t.DiskMiB)<<20)
		e.set("traffic_queue_disk_used_bytes", t.DiskUsedBytes)
		e.set("traffic_queue_disk_allocated_bytes", t.DiskAllocatedBytes)
		e.set("traffic_queue_write_events_per_second", t.WriteRate)
		e.set("traffic_queue_ack_events_per_second", t.AckRate)
		if t.FillSeconds != nil {
			e.set("traffic_queue_fill_seconds", *t.FillSeconds)
		}
		e.set("nflog_invalid_total", t.NFLOGInvalid)
		if t.RateLimited != nil {
			e.set("nflog_rate_limited_total", *t.RateLimited)
		}
	}
	e.infrastructure(s)
	e.repositories(s, now)
}
func (e exposition) geo(g geoState, running bool) {
	e.set("geoip_prefixes", g.Prefixes)
	e.set("geoip_loaded", g.Prefixes > 0)
	e.set("geoip_updating", running)
	e.set("geoip_last_check_timestamp_seconds", g.Checked)
	e.set("geoip_updated_timestamp_seconds", g.Updated)
	e.set("geoip_update_error", g.Error != "")
	e.set("geoip_interval_seconds", g.Interval*3600)
	e.set("geoip_next_check_timestamp_seconds", g.next())
}

func exporterInstalled() bool { _, err := os.Stat(promexport.Unit); return err == nil }
func (s *Server) writePrometheus(sample metrics.Sample, readErr error) {
	if s.AgentSocket == "" || !exporterInstalled() {
		return
	}
	e := exposition{}
	e.set("build_info", 1, "version", version)
	e.set("agent_metrics_up", readErr == nil)
	if readErr == nil {
		e.host(sample)
	}
	e.health(s.promMonitor.Load(), time.Now())
	if m := s.traffic; m != nil && m.geoMu.TryLock() {
		g, running := m.geo, m.geoRunning
		m.geoMu.Unlock()
		e.geo(g, running)
	}
	// The dynamic exporter user may traverse only this dedicated runtime
	// directory. The private VPN auth directory retains its original mode.
	if st, err := os.Stat(promexport.Directory); err != nil {
		return
	} else if st.Mode().Perm() != 0751 {
		if err := os.Chmod(promexport.Directory, 0751); err != nil {
			return
		}
	}
	if err := promexport.Write(promexport.Snapshot, e.render()); err != nil {
		slog.Warn("write Prometheus snapshot", "error", err)
	}
}

func (e exposition) infrastructure(s *monitorMetrics) {
	a := s.agent
	if f := a.Routing; f != nil {
		e.set("frr_up", f.Running)
		e.set("frr_standby", f.Standby)
		e.set("bgp_peers", f.Peers)
		e.set("bgp_established", f.Up)
		e.set("bgp_prefixes_received", f.Received)
		e.set("bgp_prefixes_sent", f.Sent)
	}
	if a.Master != nil {
		e.set("ha_vip_local", *a.Master)
	}
	if a.EVEDrops != nil {
		e.set("suricata_eve_dropped_total", *a.EVEDrops)
	}
	if a.NFQDrops != nil {
		e.set("suricata_nfqueue_dropped_total", *a.NFQDrops)
	}
	for _, g := range a.WAN {
		// A gateway can share an interface with other next hops. Do not expose its address.
		hash := sha256.Sum256([]byte(g.Interface + "/" + g.Gateway))
		labels := []string{"interface", g.Interface, "gateway", fmt.Sprintf("%x", hash[:6])}
		e.set("gateway_active", g.Active, labels...)
		e.set("gateway_up", g.State == "healthy", labels...)
		e.set("gateway_last_check_timestamp_seconds", g.CheckedAt, labels...)
		if g.Samples > 0 {
			e.set("gateway_loss_percent", g.Loss, labels...)
			e.set("gateway_latency_seconds", g.LatencyMS/1000, labels...)
		}
	}
	if s.certsOK {
		e.set("certificates_expiring", s.expiring)
		if !s.nearest.IsZero() {
			e.set("certificate_nearest_expiry_timestamp_seconds", s.nearest)
		}
	}
	if s.clickhouse {
		e.set("clickhouse_last_write_timestamp_seconds", s.lastWrite)
		e.set("clickhouse_ack_failures_total", s.ackFailures)
	}
	e.set("vpn_metrics_up", s.vpnOK)
	if !s.vpnOK {
		return
	}
	for _, proto := range []string{"WireGuard", "OpenVPN", "IPsec"} {
		sessions, up, total := 0, 0, 0
		for _, v := range s.vpn {
			if v.Protocol != proto {
				continue
			}
			total++
			sessions += v.Sessions
			switch v.State {
			case "ready", "up", "established":
				up++
			}
		}
		e.set("vpn_sessions", sessions, "protocol", proto)
		e.set("vpn_tunnels", total, "protocol", proto)
		e.set("vpn_tunnels_up", up, "protocol", proto)
	}
}

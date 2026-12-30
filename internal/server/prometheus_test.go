package server

import (
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/netdiag"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestPrometheusGFW(t *testing.T) {
	now := time.Unix(1800000000, 0)
	free := uint64(90000000)
	e := exposition{}
	e.host(metrics.Sample{Interfaces: []metrics.Interface{{Name: "eth0", RXDrops: 4}}, XDP: &metrics.XDP{Ports: []metrics.XDPPort{{Name: "eth0", Passed: 100, Manual: 2, Feed: 30}}}})
	e.geo(geoState{GeoSnapshot: traffic.GeoSnapshot{Prefixes: 123, Edition: "secret"}, Error: "secret", Updated: now}, false)
	m := &monitorMetrics{
		sampled: now, feedReady: true, subscribed: true,
		agent:     agent.MonitorState{IDSRevision: 1, ETSource: "et-open", ETRules: 4096, IOCFiles: 300},
		feed:      store.FeedStatus{SuccessAt: now.Format(time.RFC3339), Error: "secret", Entries: []feed.Entry{{Name: "iocs.json", Count: 55, Source: "secret"}}},
		sources:   []store.SourceStatus{{Name: "https://secret", Error: "secret"}},
		checks:    []monitor.Check{{ID: "ids", State: "ok", Detail: "secret"}, {ID: "gateway/secret", State: "off"}},
		collector: &traffic.Status{DiskFree: &free, Audit: traffic.AuditStats{Ready: true, QueueSeen: 184, QueueBreaks: 2, GSO: 8, Original: 101, Reply: 83, VPPEgress: 175, RingFrames: 7, RingRows: 180}, WorkerQueues: map[int]traffic.WorkerDepth{2: {Rows: 4, Bytes: 4096}}, NFLOGReceived: 9821, NFLOGLoss: 2, ConntrackLoss: 3, OutageRows: 2500, OutageBytes: 600000, ConntrackReceived: 120, Lost: 1},
	}
	e.health(m, now)
	b := string(e.render())
	for _, line := range []string{
		`gfw_xdp_dropped_packets_total{interface="eth0",reason="feed"} 30`,
		`gfw_xdp_dropped_packets_total{interface="eth0",reason="manual"} 2`,
		`gfw_interface_receive_drops_total{interface="eth0"} 4`,
		"gfw_geoip_prefixes 123", "gfw_geoip_update_error 1", "gfw_geoip_loaded 1",
		`gfw_ioc_repository_entries{repository="iocs.json"} 55`,
		`gfw_ioc_repository_up{repository="iocs.json"} 0`,
		`gfw_suricata_et_rules{source="et-open"} 4096`,
		"gfw_suricata_file_ioc_hashes 300",
		`gfw_traffic_received_total{source="nflog"} 9821`,
		"gfw_traffic_nflog_loss_signals_total 2", "gfw_traffic_conntrack_loss_signals_total 3",
		"gfw_traffic_queue_outage_5m_events 2500", "gfw_traffic_queue_outage_5m_bytes 600000",
		`gfw_audit_committed_total{direction="original"} 101`,
		`gfw_audit_committed_total{direction="reply"} 83`,
		`gfw_audit_nfqueue_messages_total 184`,
		`gfw_audit_nfqueue_sequence_breaks_total 2`,
		`gfw_audit_nfqueue_gso_total 8`,
		`gfw_traffic_queue_disk_free_bytes 90000000`,
		`gfw_vpp_egress_committed_total 175`,
		`gfw_vpp_ring_rows_total 180`,
		`gfw_vpp_ring_frames_total 7`,
		`gfw_vpp_worker_queue_bytes{worker="2"} 4096`,
		`gfw_service_up{service="ids"} 1`,
	} {
		if !strings.Contains(b, line+"\n") {
			t.Fatal(line, b)
		}
	}
	if strings.Contains(b, "secret") {
		t.Fatal(b)
	}
	stale := exposition{}
	stale.health(m, now.Add(2*time.Minute))
	if string(stale.render()) != "# TYPE gfw_monitor_up gauge\ngfw_monitor_up 0\n" {
		t.Fatal(string(stale.render()))
	}
}

func TestInfraMetrics(t *testing.T) {
	yes := true
	drop := uint64(7)
	e := exposition{}
	e.infrastructure(&monitorMetrics{agent: agent.MonitorState{Master: &yes, WAN: []agent.WANStatus{{Interface: "eth0", Gateway: "secret", State: "healthy", LatencyMS: 42, Samples: 1}}, NFQDrops: &drop}, vpnOK: true, vpn: []netdiag.VPN{{Protocol: "IPsec", State: "established", Name: "secret", Sessions: 2}}, certsOK: true, expiring: 3, clickhouse: true, ackFailures: 4})
	b := string(e.render())
	for _, line := range []string{"gfw_ha_vip_local 1", "gfw_certificates_expiring 3", "gfw_clickhouse_ack_failures_total 4", `gfw_vpn_sessions{protocol="IPsec"} 2`, "gfw_suricata_nfqueue_dropped_total 7", "gfw_gateway_latency_seconds{", "} 0.042"} {
		if !strings.Contains(b, line) {
			t.Fatal(line, b)
		}
	}
	if strings.Contains(b, "secret") {
		t.Fatal("sensitive label")
	}
}

func TestTransitMetrics(t *testing.T) {
	e := exposition{}
	e.host(metrics.Sample{Transit: &metrics.Transit{Engine: "af-xdp", Confirmed: true, Ports: [2]metrics.TransitPort{{Name: "gfw0", RX: 32, RXErrors: 7, TXErrors: 9}, {Name: "gfw1", Drops: 7}}}})
	text := string(e.render())
	for _, want := range []string{"gfw_dataplane_up 1",
		`gfw_dataplane_receive_errors_total{engine="af-xdp",port="gfw0"} 7`,
		`gfw_dataplane_transmit_errors_total{engine="af-xdp",port="gfw0"} 9`, `gfw_dataplane_receive_packets_total{engine="af-xdp",port="gfw0"} 32`, `gfw_dataplane_drops_total{engine="af-xdp",port="gfw1"} 7`} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s in %s", want, text)
		}
	}
}

package agent

import (
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/services"
	"testing"
)

func TestMonitorOnlyRestartsConfirmedService(t *testing.T) {
	m, firewall, _ := testManager(t)
	b := &fakeServices{}
	m.SetServicesBackend(b)
	change := serviceRequest("mon-services")
	if _, err := m.ServicesApply(change); err != nil {
		t.Fatal(err)
	}
	in := RestartRequest{ID: "services", Revision: change.Revision}
	if !m.monitorState().Pending || m.restartMonitored(in) == nil {
		t.Fatal("applied pending service")
	}
	if _, err := m.Confirm(change.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.restartMonitored(in); err != nil || b.activations != 1 {
		t.Fatal("healthy service restarted", err)
	}
	b.config = services.Default()
	in.Revision++
	if m.restartMonitored(in) == nil {
		t.Fatal("stale revision accepted")
	}
	in.Revision--
	if err := m.restartMonitored(in); err != nil || b.activations != 2 || b.Verify(change.Config) != nil {
		t.Fatal(err)
	}
	in.Manual = true
	if err := m.restartMonitored(in); err != nil || b.activations != 3 {
		t.Fatal(err)
	}
	in.ID = "other"
	if m.restartMonitored(in) == nil || firewall.replaces != 0 {
		t.Fatal("unexpected action")
	}
}
func TestMonitorLeavesIPSClosed(t *testing.T) {
	m, fw, _ := testManager(t)
	q := &fakeNFT{}
	sensor := &testSensor{}
	m.SetIDSBackend(sensor)
	m.SetIPSBackend(q)
	cfg := ids.Config{Enabled: true, Mode: "ips", FailurePolicy: "closed", Interfaces: []string{"lan0", "wan0"}}
	m.j.IDSConfirmed = &cfg
	m.j.IDSRevision = 3
	snap := ipsSnapshot(cfg)
	m.ipsConfirmed = &snap
	in := RestartRequest{ID: "ids", Revision: 3}
	if m.restartMonitored(in) == nil || sensor.config.Enabled {
		t.Fatal("started despite NFQUEUE drift")
	}
	q.live = snap
	if err := m.restartMonitored(in); err != nil || sensor.Verify(cfg) != nil || fw.replaces != 0 || q.replaces != 0 || q.live != snap {
		t.Fatal("changed inline rules", err)
	}
}

func TestVirtioRequiresConsistentDriverCounters(t *testing.T) {
	for _, bad := range []map[string]uint64{nil, {"rx_drops": 9}, {"rx_xdp_drops": 0}, {"rx_drops": 9, "rx_xdp_drops": 10}, {"rx_drops": 14, "rx_xdp_drops": 8}} {
		if virtioOverlap(bad, 12) != nil {
			t.Fatal(bad)
		}
	}
	if n := virtioOverlap(map[string]uint64{"rx_drops": 11, "rx_xdp_drops": 7}, 12); n == nil || *n != 7 {
		t.Fatal(n)
	}
}

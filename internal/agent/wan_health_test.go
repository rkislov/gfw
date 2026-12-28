package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
)

func TestWANQualityAndHysteresis(t *testing.T) {
	m := &netconfig.MultiWAN{FailureCount: 2, RecoveryCount: 2}
	w := netconfig.WAN{MaxLatency: 50}
	var h wanHealth
	sample := func(ms int, state string) {
		t.Helper()
		s := wanSample{latency: time.Duration(ms) * time.Millisecond}
		if ms == 0 {
			s.err = errors.New("timeout")
		}
		h.observe(m, w, s, time.Now())
		if h.State != state {
			t.Fatalf("%d: %+v want %s", ms, h, state)
		}
	}
	sample(10, "healthy")
	sample(80, "degraded")
	sample(0, "down")
	sample(10, "down")
	sample(0, "down")
	if h.Loss != 40 {
		t.Fatal(h.Loss)
	}
	sample(10, "down")
	sample(10, "healthy")
	w.MaxLoss = 20
	sample(10, "degraded")
	sample(10, "down")
	w.MaxLoss = 0
	sample(10, "down")
	for range 20 {
		sample(12, "healthy")
	}
	if h.Loss != 0 || h.Samples != 20 || h.LatencyMS != 12 {
		t.Fatal(h)
	}
}
func TestWANLevelSelection(t *testing.T) {
	m := &netconfig.MultiWAN{Mode: "failover", WANs: []netconfig.WAN{
		{Interface: "a", Gateway: "192.0.2.1", Metric: 20}, {Interface: "b", Gateway: "198.51.100.1", Metric: 10},
		{Interface: "c", Gateway: "2001:db8::1", Metric: 5}, {Interface: "d", Gateway: "203.0.113.1", Metric: 30},
	}}
	h := make([]wanHealth, 4)
	if selectWAN(m, h, 6, nil)[0] != 2 || selectWAN(m, h, 4, nil)[0] != 1 {
		t.Fatal("families mixed")
	}
	g := &netconfig.GatewayGroup{Members: []netconfig.GatewayMember{{Interface: "a", Tier: 1}, {Interface: "b", Tier: 1}, {Interface: "d", Tier: 2}}}
	if len(selectWAN(m, h, 4, g)) != 2 {
		t.Fatal("tier 1 must balance")
	}
	h[0].State = "down"
	h[1].State = "down"
	if s := selectWAN(m, h, 4, g); len(s) != 1 || s[0] != 3 {
		t.Fatal(s)
	}
	h[3].State = "down"
	if len(selectWAN(m, h, 4, g)) != 0 {
		t.Fatal("dead gateway selected")
	}
}

func TestSDWANSLA(t *testing.T) {
	g := netconfig.GatewayGroup{Name: "voice", Family: 4, SDWAN: &netconfig.SDWAN{Strategy: "latency", LatencyMS: 45, MarginMS: 5}, Members: []netconfig.GatewayMember{{Interface: "a", Tier: 1}, {Interface: "b", Tier: 1}}}
	m := &netconfig.MultiWAN{WANs: []netconfig.WAN{{Interface: "a"}, {Interface: "b"}}, Groups: []netconfig.GatewayGroup{g}, FailureCount: 2, RecoveryCount: 2}
	h := make([]wanHealth, 2)
	round := func(a, b int, want int) {
		t.Helper()
		for i, v := range []int{a, b} {
			h[i].observe(m, m.WANs[i], wanSample{latency: time.Duration(v) * time.Millisecond}, time.Now())
		}
		got := selectWAN(m, h, 4, &g)
		if want < 0 && len(got) != 0 || want >= 0 && (len(got) != 1 || got[0] != want) {
			t.Fatalf("expected %d, got %v states=%+v", want, got, h)
		}
	}
	round(12, 14, -1)
	round(12, 14, 0)
	prev := h[1].sla[g.Name]
	prev.selected = true
	h[1].sla[g.Name] = prev
	round(12, 14, 1)
	round(12, 200, 0)
	round(12, 200, 0)
	if h[1].JitterMS <= 0 || len(h[1].Excluded) != 1 || len(selectWAN(m, h, 4, nil)) != 2 {
		t.Fatal(h)
	}
	round(200, 200, 0)
	round(200, 200, -1)
	g.SDWAN.JitterMS = 2
	for range 24 {
		for i := range h {
			h[i].observe(m, m.WANs[i], wanSample{latency: 10 * time.Millisecond}, time.Now())
		}
	}
	g.SDWAN.Strategy = "balance"
	g.SDWAN.MarginMS = 0
	if len(selectWAN(m, h, 4, &g)) != 2 {
		t.Fatal(h)
	}
}

func TestSDWANRecoveryAndAlerts(t *testing.T) {
	g := netconfig.GatewayGroup{Name: "office", Family: 4, SDWAN: &netconfig.SDWAN{Strategy: "balance", Loss: 25}, Members: []netconfig.GatewayMember{{Interface: "a", Tier: 1}, {Interface: "b", Tier: 1}}}
	m := &netconfig.MultiWAN{Enabled: true, WANs: []netconfig.WAN{{Interface: "a"}, {Interface: "b"}}, Groups: []netconfig.GatewayGroup{g}, FailureCount: 1, RecoveryCount: 2}
	h := wanHealth{WANStatus: WANStatus{Interface: "a"}}
	sample := func(err error, want string) {
		t.Helper()
		h.observe(m, m.WANs[0], wanSample{err: err, latency: 10 * time.Millisecond}, time.Now())
		h.Groups = nil
		if h.sla["office"].eligible {
			h.Groups = []string{"office"}
		}
		if c := sdwanChecks(m, []WANStatus{h.WANStatus}); len(c) != 1 || c[0].State != want {
			t.Fatal(c, h)
		}
	}
	sample(nil, "unknown")
	sample(nil, "ok")
	sample(errors.New("down"), "error")
	sample(nil, "error")
	sample(nil, "ok")
	sample(errors.New("down"), "error")
	sample(nil, "error")
	sample(nil, "error")
	sample(nil, "ok")
}

func TestSDWANTemplates(t *testing.T) {
	profiles := sdwanProfiles("../../deploy/integrations/sd-wan.json")
	if len(profiles) != 3 || profiles[0].Policy.Strategy != "latency" || profiles[2].Policy.Strategy != "balance" {
		t.Fatal(profiles)
	}
	if sdwanProfiles(t.TempDir()) != nil || sdwanProfiles("missing.json") != nil {
		t.Fatal("plugin marker")
	}
}

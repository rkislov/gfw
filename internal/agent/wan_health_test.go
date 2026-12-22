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

package monitor

import (
	"path/filepath"
	"testing"
	"time"
)

func drops(v uint64) *uint64 { return &v }

func TestNICInterval(t *testing.T) {
	base := NIC{Index: 2, RX: 5813, TX: 60, Program: 1613, Feed: 100, Manual: 10, DriverXDP: drops(5700)}
	for _, test := range []struct {
		name             string
		change           func(*NIC)
		state            string
		rx, tx, excluded uint64
	}{
		{"feed and manual", func(n *NIC) { n.RX += 17; n.Feed += 13; n.Manual += 4; n.DriverXDP = drops(5717) }, "ok", 0, 0, 17},
		{"real drops mixed with blocks", func(n *NIC) { n.RX += 20; n.TX += 3; n.Feed += 17; n.DriverXDP = drops(5717) }, "error", 3, 3, 17},
		{"TX never compensated", func(n *NIC) { n.TX++; n.Feed += 10; n.DriverXDP = drops(5710) }, "error", 0, 1, 0},
		{"driver drops outside policy", func(n *NIC) { n.RX += 9; n.Manual += 2; n.DriverXDP = drops(5709) }, "error", 7, 0, 2},
		{"only confirmed overlap", func(n *NIC) { n.RX += 9; n.Feed += 10; n.DriverXDP = drops(5704) }, "error", 5, 0, 4},
		{"no overlap data", func(n *NIC) { n.RX += 8; n.Feed += 8; n.DriverXDP = nil }, "error", 8, 0, 0},
		{"driver reset", func(n *NIC) { n.RX++; n.Feed++; n.DriverXDP = drops(1) }, "error", 1, 0, 0},
		{"different program", func(n *NIC) { n.Program++; n.Feed += 500; n.RX++; n.DriverXDP = drops(5720) }, "error", 1, 0, 0},
		{"changed ifindex", func(n *NIC) { n.Index++; n.RX += 100 }, "unknown", 0, 0, 0},
		{"rx reset with tx loss", func(n *NIC) { n.RX = 1; n.TX++ }, "error", 0, 1, 0},
		{"tx reset", func(n *NIC) { n.TX = 0 }, "unknown", 0, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			n := base
			test.change(&n)
			c := Interface("eth0", n)
			c.observeNIC(&base)
			var got NICDelta
			if c.Delta != nil {
				got = *c.Delta
			}
			if c.State != test.state || got.RX != test.rx || got.TX != test.tx || got.Excluded != test.excluded {
				t.Fatalf("%v %+v", c.State, got)
			}
		})
	}
}

func TestNICAlarmsAndRecovery(t *testing.T) {
	m := openTest(t, filepath.Join(t.TempDir(), "state"))
	cfg := m.View().Settings
	cfg.SIEM = true
	if err := m.Save(cfg, false, false); err != nil {
		t.Fatal(err)
	}
	sample := func(rx, tx, feed uint64) View {
		t.Helper()
		c := Interface("eth0", NIC{Index: 2, RX: rx, TX: tx, Program: 8, DriverXDP: drops(feed + 5000), Feed: feed})
		if _, err := m.Observe(time.Now(), []Check{c}, 1); err != nil {
			t.Fatal(err)
		}
		return m.View()
	}
	sample(6000, 0, 200)
	if v := sample(6017, 0, 217); v.Queued != 0 || len(v.Events) != 0 || v.Checks[0].Delta.Feed != 17 {
		t.Fatal(v)
	}
	if v := sample(6022, 1, 220); v.Queued != 1 || v.Events[0].Kind != "incident" || v.Checks[0].Delta.RX != 2 {
		t.Fatal(v)
	}
	if v := sample(6026, 2, 224); v.Queued != 1 {
		t.Fatal(v)
	}
	if v := sample(6030, 2, 228); v.Queued != 2 || v.Events[0].Kind != "recovered" {
		t.Fatal(v)
	}
	if v := sample(6040, 2, 238); v.Queued != 2 {
		t.Fatal(v)
	}
}

package server

import (
	"github.com/rkislov/gfw/internal/metrics"
	"testing"
	"time"
)

func TestDropJournal(t *testing.T) {
	var h metricWindow
	port := metrics.XDPPort{Index: 2, Name: "eth0", Program: 17, Feed: 100}
	tick := func(ms int64) {
		h.recordDrops(metrics.Sample{UptimeMS: ms, XDP: &metrics.XDP{Ports: []metrics.XDPPort{port}}}, time.Now())
	}
	tick(1000)
	port.Feed += 3
	tick(3000)
	port.Program++
	port.Feed += 50
	tick(5000)
	port.Manual++
	tick(30000)
	port.Feed = 0
	tick(32000)
	if len(h.drops) != 1 || h.drops[0].Feed != 3 || h.drops[0].Duration != 2000 {
		t.Fatal(h.drops)
	}
	for i := range 125 {
		port.Manual++
		tick(34000 + int64(i)*2000)
	}
	if len(h.drops) != 100 || h.drops[0].Manual != 1 {
		t.Fatal(len(h.drops))
	}
}

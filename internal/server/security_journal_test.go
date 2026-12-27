package server

import (
	"encoding/json"
	"github.com/rkislov/gfw/internal/httpsproxy"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/metrics"
	"net/http/httptest"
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

func TestSecuritySeries(t *testing.T) {
	var tls, xdp securityHistory
	now := time.Unix(3604, 0)
	tls.slot(now.Add(-10 * time.Minute)).Checked = 4000
	tls.slot(now.Add(-20 * time.Second)).Blocked = 3
	xdp.slot(now).Sampled = true
	out := securitySeries(now.Add(-40*time.Second), now, tls, xdp)
	if out[26].Available || !out[27].Available || out[28].Blocked != 3 || out[28].Sampled || !out[29].Sampled || out[29].Dropped != 0 || out[29].Checked != 0 {
		t.Fatal(out)
	}
}

func TestSecurityCountsBeyondJournalLimit(t *testing.T) {
	s := Server{started: time.Now()}
	for range 350 {
		s.https.record(httpsproxy.Event{Result: "block", Verdict: ids.Verdict{IOC: true}})
	}
	s.https.record(httpsproxy.Event{Result: "clean"})
	w := httptest.NewRecorder()
	s.securityJournal(w, httptest.NewRequest("GET", "/api/v1/security/events", nil))
	var data struct {
		Series securityHistory
		HTTPS  []httpsproxy.Event
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	var counts securityBucket
	for _, b := range data.Series {
		counts.Checked += b.Checked
		counts.Blocked += b.Blocked
		counts.IOC += b.IOC
	}
	if len(data.HTTPS) != 100 || counts.Checked != 351 || counts.Blocked != 350 || counts.IOC != 350 {
		t.Fatal(len(data.HTTPS), counts)
	}
}

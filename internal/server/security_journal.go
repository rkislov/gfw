package server

import (
	"net/http"
	"slices"
	"time"

	"github.com/rkislov/gfw/internal/metrics"
)

// XDP records are interval counts. Neither a client address nor an exact
// packet timestamp can be inferred from per-interface counters.
type xdpInterval struct {
	At       time.Time `json:"at"`
	Port     string    `json:"port"`
	Duration int64     `json:"duration_ms"`
	Feed     uint64    `json:"feed"`
	Manual   uint64    `json:"manual"`
}

func (h *metricWindow) recordDrops(s metrics.Sample, now time.Time) {
	if s.XDP == nil || s.XDP.Busy || s.XDP.Error != "" {
		return
	}
	for _, cur := range s.XDP.Ports {
		prev, ok := h.lastPorts[cur.Index]
		dt := s.UptimeMS - h.lastSample
		if !ok || dt <= 0 || dt > 10000 || prev.Name != cur.Name || cur.Program != prev.Program || cur.Manual < prev.Manual || cur.Feed < prev.Feed {
			continue
		}
		b := h.security.slot(now)
		b.Sampled = true
		b.Dropped += (cur.Manual - prev.Manual) + (cur.Feed - prev.Feed)
		if cur.Manual != prev.Manual || cur.Feed != prev.Feed {
			h.drops = append(h.drops, xdpInterval{now, cur.Name, dt, cur.Feed - prev.Feed, cur.Manual - prev.Manual})
		}
	}
	if len(h.drops) > 100 {
		h.drops = h.drops[len(h.drops)-100:]
	}
	h.lastSample = s.UptimeMS
	if h.lastPorts == nil {
		h.lastPorts = make(map[int]metrics.XDPPort)
	}
	clear(h.lastPorts)
	for _, port := range s.XDP.Ports {
		h.lastPorts[port.Index] = port
	}
}

// Expose journal rows to the security role without exposing CA or TLS settings.
func (s *Server) securityJournal(w http.ResponseWriter, r *http.Request) {
	h := &s.metricHistory
	h.mu.Lock()
	xdp := h.security
	drops := slices.Clone(h.drops)
	h.mu.Unlock()
	s.https.mu.Lock()
	tls := s.https.security
	events := slices.Clone(s.https.events)
	s.https.mu.Unlock()
	slices.Reverse(events)
	slices.Reverse(drops)
	respond(w, 200, map[string]any{"https": events[:min(100, len(events))], "xdp": drops, "series": securitySeries(s.started, time.Now(), tls, xdp)})
}

// Retain aggregates independently of the 100-row journal. Each history is
// protected by the same mutex as its corresponding journal.
const securityStep = 20 * time.Second

type securityBucket struct {
	At        time.Time `json:"at"`
	Checked   uint64    `json:"checked"`
	Blocked   uint64    `json:"blocked"`
	IOC       uint64    `json:"ioc"`
	Dropped   uint64    `json:"dropped"`
	Sampled   bool      `json:"sampled"`
	Available bool      `json:"available"`
}
type securityHistory [30]securityBucket

func (h *securityHistory) slot(at time.Time) *securityBucket {
	at = at.UTC().Truncate(securityStep)
	b := &h[uint64(at.Unix()/int64(securityStep/time.Second))%uint64(len(h))]
	if !b.At.Equal(at) {
		*b = securityBucket{At: at}
	}
	return b
}
func securitySeries(start, now time.Time, tls, xdp securityHistory) securityHistory {
	var out securityHistory
	for i := range out {
		at := now.Add(-time.Duration(len(out)-1-i) * securityStep)
		t, x := tls.slot(at), xdp.slot(at)
		out[i] = *t
		out[i].Available = !t.At.Before(start.Truncate(securityStep))
		out[i].Sampled = x.Sampled
		out[i].Dropped = x.Dropped
	}
	return out
}

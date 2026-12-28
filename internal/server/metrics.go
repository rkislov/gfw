package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/metrics"
)

func (s *Server) readMetrics(ctx context.Context) (metrics.Sample, error) {
	if s.AgentSocket == "" {
		return metrics.Read()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var sample metrics.Sample
	err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/metrics", nil, &sample)
	return sample, err
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	sample, err := s.readMetrics(r.Context())
	if err != nil {
		s.metricsError(w, err)
		return
	}
	respond(w, 200, sample)
}

func (s *Server) metricsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, metrics.ErrUnsupported):
		fail(w, 501, "Метрики доступны на Linux")
	case s.AgentSocket != "":
		fail(w, 503, "Метрики Linux-агента недоступны")
	default:
		fail(w, 503, "Не удалось прочитать метрики узла")
	}
}

// Keep one extra baseline for the first rate in the two-minute chart.
type metricWindow struct {
	security   securityHistory
	lastSample int64
	lastPorts  map[int]metrics.XDPPort
	drops      []xdpInterval
	mu         sync.Mutex
	samples    []metrics.Sample
	err        error
}

func (h *metricWindow) add(sample metrics.Sample, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.err = err
	if err != nil {
		return
	}
	h.recordDrops(sample, time.Now().UTC())
	n := len(h.samples)
	if n > 0 && sample.UptimeMS <= h.samples[n-1].UptimeMS {
		h.samples = nil
	}
	h.samples = append(h.samples, sample)
	for len(h.samples) > 62 || sample.UptimeMS-h.samples[0].UptimeMS > 124000 {
		h.samples[0] = metrics.Sample{}
		h.samples = h.samples[1:]
	}
}

func (s *Server) RunMetrics(ctx context.Context) {
	var next time.Time
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		sample, err := s.readMetrics(ctx)
		s.metricHistory.add(sample, err)
		s.writePrometheus(sample, err)
		if v := sample.Transit; err == nil && v != nil && s.traffic != nil && time.Now().After(next) {
			next = time.Now().Add(30 * time.Second)
			m := s.traffic
			m.mu.Lock()
			client, ready := m.client, m.initialized
			m.mu.Unlock()
			if ready && client != nil {
				go func(sample metrics.Transit) {
					timeout, stop := context.WithTimeout(ctx, 5*time.Second)
					defer stop()
					if err := client.Transit(timeout, sample); err != nil {
						slog.Warn("ClickHouse: статистика VPP", "error", err)
					}
				}(*v)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) metricsHistory(w http.ResponseWriter, r *http.Request) {
	var after int64 = -1
	if raw := r.URL.Query().Get("after"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			fail(w, 400, "Некорректное время замера")
			return
		}
		after = v
	}
	h := &s.metricHistory
	h.mu.Lock()
	err := h.err
	// A missing cursor means a restart or a long pause. Return the complete window.
	start := slices.IndexFunc(h.samples, func(v metrics.Sample) bool { return v.UptimeMS == after }) + 1
	samples := slices.Clone(h.samples[start:])
	h.mu.Unlock()
	if err != nil {
		s.metricsError(w, err)
		return
	}
	if samples == nil {
		samples = []metrics.Sample{}
	}
	respond(w, 200, struct {
		Reset   bool             `json:"reset"`
		Samples []metrics.Sample `json:"samples"`
	}{start == 0, samples})
}

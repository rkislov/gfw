package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

type geoState struct {
	traffic.GeoSnapshot
	Interval int       `json:"interval_hours"`
	Checked  time.Time `json:"checked"`
	Updated  time.Time `json:"updated"`
	Error    string    `json:"error"`
}

func (g geoState) next() time.Time {
	if g.Interval == 0 || g.Checked.IsZero() {
		return time.Time{}
	}
	h := g.Interval
	if g.Error != "" {
		h = 1
	}
	return g.Checked.Add(time.Duration(h) * time.Hour)
}
func geoKey(c traffic.Destination) string {
	return fmt.Sprintf("geoip-%x", sha256.Sum256([]byte(c.URL+"\x00"+c.Database)))
}
func (m *trafficManager) readGeo(c traffic.Destination) (geoState, error) {
	var g geoState
	err := m.vault.Get(geoKey(c), &g)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return g, err
}

func (s *Server) geoIP(w http.ResponseWriter, r *http.Request) {
	m := s.traffic
	if m == nil {
		fail(w, 503, "Журналирование недоступно")
		return
	}
	m.geoMu.Lock()
	defer m.geoMu.Unlock()
	m.mu.Lock()
	ready := m.initialized
	m.mu.Unlock()
	if r.Method != http.MethodGet {
		if m.client == nil || !ready {
			fail(w, 503, "Сначала подключите ClickHouse")
			return
		}
		if m.geoRunning {
			fail(w, 409, "GeoIP уже обновляется")
			return
		}
		var in struct {
			Interval *int `json:"interval_hours"`
		}
		if decode(w, r, &in) != nil {
			fail(w, 400, "Некорректный запрос GeoIP")
			return
		}
		action := "geoip.update"
		if r.Method == http.MethodPut {
			if in.Interval == nil || (*in.Interval != 0 && *in.Interval != 24 && *in.Interval != 72 && *in.Interval != 168) {
				fail(w, 422, "Выберите интервал обновления")
				return
			}
			action = fmt.Sprintf("geoip.interval:%d", *in.Interval)
		}
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, action, 0); err != nil {
			s.internal(w, err)
			return
		}
		if r.Method == http.MethodPut {
			g := m.geo
			g.Interval = *in.Interval
			if err := m.vault.Put(geoKey(m.config), g); err != nil {
				s.internal(w, err)
				return
			}
			m.geo = g
		}
		if r.Method == http.MethodPost || (m.geo.Interval > 0 && !time.Now().Before(m.geo.next())) {
			m.geoRunning = true
			m.geoStart <- struct{}{}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"state": m.geo, "running": m.geoRunning, "ready": ready, "next": m.geo.next()})
}

// Bulk imports run independently of traffic delivery and never hold the
// collector's mutex over downloads, parsing, ClickHouse queries or retries.
func (s *Server) RunGeoIP(ctx context.Context) {
	m := s.traffic
	if m == nil {
		return
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m.geoMu.Lock()
			m.mu.Lock()
			ready := m.initialized
			m.mu.Unlock()
			if m.geoRunning || !ready || m.geo.Interval == 0 || time.Now().Before(m.geo.next()) {
				m.geoMu.Unlock()
				continue
			}
			m.geoRunning = true
			m.geoMu.Unlock()
		case <-m.geoStart:
		}
		m.geoMu.Lock()
		g, c := m.geo, m.client
		m.geoMu.Unlock()
		job, cancel := context.WithTimeout(ctx, 5*time.Minute)
		snap, err := c.UpdateGeo(job, g.GeoSnapshot)
		cancel()
		now := time.Now().UTC()
		g.Checked = now
		g.Error = ""
		if err != nil {
			g.Error = err.Error()
		} else {
			if snap != g.GeoSnapshot {
				g.Updated = now
			}
			g.GeoSnapshot = snap
		}
		m.geoMu.Lock()
		if e := m.vault.Put(geoKey(m.config), g); e != nil {
			g = m.geo
			g.Checked = now
			g.Error = "Не удалось записать состояние GeoIP"
		}
		m.geo = g
		m.geoRunning = false
		m.geoMu.Unlock()
		event := "geoip.ready:" + g.Edition
		if g.Error != "" {
			event = "geoip.failed"
		}
		_ = s.Store.LogAuditActor(ctx, "system", event, 0)
	}
}

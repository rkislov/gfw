package server

import (
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestGeoSchedule(t *testing.T) {
	s, h := setup(t)
	dir := t.TempDir() + "/traffic"
	if err := s.EnableTraffic(dir); err != nil {
		t.Fatal(err)
	}
	dest := traffic.Destination{URL: "http://127.0.0.1:8123", Database: "gfw"}
	m := s.traffic
	m.config = dest
	m.client = traffic.Connect(dest)
	m.initialized = true
	const path = "/api/v1/traffic/geoip"
	headers := map[string]string{"Authorization": "Bearer " + testToken}
	if w := request(h, "POST", path, "{}", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(h, "PUT", path, `{"interval_hours":-1}`, headers); w.Code != 422 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "PUT", path, `{"interval_hours":24}`, headers); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "POST", path, "{}", headers); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if !m.geoRunning || len(m.geoStart) != 1 {
		t.Fatal("not scheduled")
	}
	if err := m.vault.Put("clickhouse", dest); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTraffic(dir); err != nil {
		t.Fatal(err)
	}
	g := s.traffic.geo
	if g.Interval != 24 || !g.next().IsZero() {
		t.Fatal(g)
	}
	g.Checked = time.Now()
	if g.next().Sub(g.Checked) != 24*time.Hour {
		t.Fatal(g)
	}
	g.Error = "offline"
	if g.next().Sub(g.Checked) != time.Hour {
		t.Fatal(g)
	}
	dest.Database = "another"
	if other, err := s.traffic.readGeo(dest); err != nil || other.Interval != 0 {
		t.Fatal(other, err)
	}
}

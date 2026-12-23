package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestCountryPolicyRefreshLastGood(t *testing.T) {
	var fail atomic.Bool
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("query"), "generation=5 AND country='RU'") {
			t.Error("unexpected query")
		}
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("203.0.113.0/24\n2001:db8::/32\n"))
	}))
	defer ch.Close()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(db, testToken, "")
	s.traffic = &trafficManager{client: traffic.Connect(traffic.Destination{URL: ch.URL, Database: "gfw"}), geo: geoState{GeoSnapshot: traffic.GeoSnapshot{Slot: "a", Generation: 5, Prefixes: 2}}}
	cfg := sourceConfig()
	cfg.AddressGroups[0].Sources = []policy.AddressSource{{Kind: "geoip", Name: "RU", IntervalMinutes: 5, Count: 1, Data: []byte{32, 192, 0, 2, 1}}}
	cfg.Rules = []policy.Rule{{ID: "country", Name: "Country", Enabled: true, Family: "ipv4", Chain: "forward", Protocol: "any", Action: "drop", SourceGroup: "clients"}}
	ctx := t.Context()
	if _, err = db.Save(ctx, 1, cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range 2 {
		fail.Store(i == 1)
		if err := s.refreshSources(ctx, now.Add(time.Duration(i)*6*time.Minute), s.fetchSource); err != nil {
			t.Fatal(err)
		}
		st, err := db.SourceStatuses(ctx)
		if err != nil || len(st) != 1 || (st[0].Error != "") != fail.Load() {
			t.Fatal(st, err)
		}
		snap, err := db.Read(ctx)
		if err != nil || snap.Revision != 3 {
			t.Fatal(snap, err)
		}
		rules, err := policy.Compile(snap.Config)
		if err != nil || !strings.Contains(rules, "203.0.113.0/24") || strings.Contains(rules, "2001:db8") {
			t.Fatal(rules, err)
		}
	}
}

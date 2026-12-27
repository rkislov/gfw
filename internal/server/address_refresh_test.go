package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/store"
)

func sourceConfig() policy.Config {
	c := policy.Default()
	c.AddressGroups = []policy.AddressGroup{{ID: "clients", Name: "Clients", Family: "ipv4", Sources: []policy.AddressSource{
		{Kind: "https", Name: "https://example.org/list", IntervalMinutes: 5, Count: 1, Data: []byte{32, 192, 0, 2, 1}},
		{Kind: "feed", Name: "feed.kislovs.ru / ips.txt", IntervalMinutes: 60, Count: 1, Data: []byte{32, 192, 0, 2, 2}},
		{Kind: "file", Name: "office.txt", Count: 1, Data: []byte{32, 192, 0, 2, 3}},
	}}}
	return c
}

func TestSourceScheduleLastGood(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "state.db")
	db, err := store.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, testToken, "")
	defer func() { s.Store.Close() }()
	if _, err = db.Save(ctx, 1, sourceConfig()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	calls := map[string]int{}
	raw := "192.0.2.4"
	var failure error
	fetch := func(ctx context.Context, kind, name string) ([]byte, error) {
		calls[kind]++
		if kind == "feed" {
			return []byte("192.0.2.5"), nil
		}
		return []byte(raw), failure
	}
	run := func(minutes int, rev int64, want byte, failed bool) {
		t.Helper()
		if err := s.refreshSources(ctx, now.Add(time.Duration(minutes)*time.Minute), fetch); err != nil {
			t.Fatal(err)
		}
		snap, err := s.Store.Read(ctx)
		if err != nil || snap.Revision != rev {
			t.Fatal(snap, err)
		}
		src := snap.Config.AddressGroups[0].Sources
		if src[0].Data[4] != want || src[1].Data[4] != 5 || src[2].Data[4] != 3 || src[0].IntervalMinutes != 5 {
			t.Fatal(src)
		}
		st, err := s.Store.SourceStatuses(ctx)
		if err != nil || len(st) != 2 || (st[0].Error != "") != failed || st[0].Success.IsZero() || failed && !st[0].Success.Equal(now) {
			t.Fatal(st, err)
		}
	}
	run(0, 3, 4, false)
	if err = s.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if s.Store, err = store.Open(file); err != nil {
		t.Fatal(err)
	}
	run(4, 3, 4, false)
	if calls["https"] != 1 {
		t.Fatal("interval lost on restart")
	}
	failure = errors.New("offline")
	run(5, 3, 4, true)
	failure = nil
	raw = ""
	run(10, 3, 4, true)
	raw = "192.0.2.6\ninvalid"
	run(15, 3, 4, true)
	raw = "192.0.2.6"
	run(20, 4, 6, false)
	run(25, 4, 6, false)
	if calls["https"] != 6 || calls["feed"] != 1 || calls["file"] != 0 {
		t.Fatal(calls)
	}
}

func TestSourceScheduleFeedAndConcurrentEdit(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	cfg := sourceConfig()
	if _, err := s.Store.Save(ctx, 1, cfg); err != nil {
		t.Fatal(err)
	}
	s.feed = &feedManager{settings: feedSettings{Key: "fixture-secret", Revision: 1}, client: &fixtureFeed{entries: []feed.Entry{{Normalized: []byte("192.0.2.7/32")}}}}
	data, err := s.fetchSource(ctx, "feed", "")
	if err != nil || string(data) != "192.0.2.7/32" {
		t.Fatal(err)
	}
	calls := 0
	err = s.refreshSources(ctx, time.Now(), func(context.Context, string, string) ([]byte, error) {
		calls++
		if calls == 1 {
			cfg.Stateful = false
			if _, err := s.Store.Save(ctx, 2, cfg); err != nil {
				t.Fatal(err)
			}
		}
		return data, nil
	})
	snap, e := s.Store.Read(ctx)
	if err != nil || e != nil || snap.Revision != 3 || snap.Config.Stateful || snap.Config.AddressGroups[0].Sources[1].Data[4] != 2 {
		t.Fatal("manual edit overwritten", err, e)
	}
}

func TestSourceScheduleOnlyConfirmedRevisions(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	if _, err := s.Store.Save(ctx, 1, sourceConfig()); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "gfw-sources-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "a.sock")
	listener, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	var confirmed atomic.Int64
	var applied atomic.Int64
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/firewall":
			respond(w, 200, agent.State{Enabled: true, ConfirmedRevision: confirmed.Load()})
		case "/v1/firewall/refresh-sources":
			var in agent.ApplyRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			applied.Store(in.Revision)
			respond(w, 200, agent.Record{ID: in.ID, Revision: in.Revision, Status: "confirmed"})
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	calls := 0
	get := func(context.Context, string, string) ([]byte, error) { calls++; return []byte("192.0.2.9"), nil }
	if err = s.refreshSources(ctx, time.Now(), get); err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	confirmed.Store(2)
	if err = s.refreshSources(ctx, time.Now(), get); err != nil || calls != 2 || applied.Load() != 3 {
		t.Fatal(err, calls, applied.Load())
	}
}

func TestRegistryFreshness(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(db, testToken, "")
	c := sourceConfig()
	src := c.AddressGroups[0].Sources[:1]
	c.AddressGroups[0].Sources = src
	src[0].Name = policy.RegistryURL
	now := time.Now().UTC().Truncate(time.Second)
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	src[0].Registry = stamp(-2 * time.Hour)
	if _, err = db.Save(ctx, 1, c); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		date, ip string
		rev      int64
		failed   bool
	}{
		{stamp(-time.Hour), "192.0.2.1", 2, false},
		{stamp(-90 * time.Minute), "192.0.2.2", 2, true},
		{"", "192.0.2.2", 2, true},
		{stamp(-8 * 24 * time.Hour), "192.0.2.2", 2, true},
		{stamp(24 * time.Hour), "192.0.2.2", 2, true},
		{stamp(0), "192.0.2.2", 3, false},
	} {
		err = s.refreshDocuments(ctx, now.Add(time.Duration(i)*5*time.Minute), func(_ context.Context, _, _ string, registry *string) ([]byte, error) {
			*registry = tc.date
			return []byte(tc.ip), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		snap, err := db.Read(ctx)
		if err != nil || snap.Revision != tc.rev || snap.Config.AddressGroups[0].Sources[0].Data[4] != byte(tc.rev-1) {
			t.Fatal(i, snap, err)
		}
		states, err := db.SourceStatuses(ctx)
		if err != nil || len(states) != 1 || (states[0].Error != "") != tc.failed || tc.failed && states[0].Registry != stamp(-time.Hour) {
			t.Fatal(i, states, err)
		}
	}
}

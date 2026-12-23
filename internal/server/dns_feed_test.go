package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/services"
)

func TestDNSSelectionAndRefresh(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	if err := s.EnableFeed(filepath.Join(t.TempDir(), "feed")); err != nil {
		t.Fatal(err)
	}
	old, latest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	fixture := &fixtureFeed{entries: []feed.Entry{{Name: "domains.txt", SHA256: old, Raw: []byte("blocked.test"), Normalized: []byte("blocked.test\n"), Count: 1}}}
	s.feed.client = fixture
	s.feed.settings = feedSettings{Revision: 1, Key: "fixture-secret", Hours: 6}
	if err := s.refreshFeed(ctx, "system", false); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	sel := &dnsSelection{Enabled: true, Auto: true, SHA256: old, Exceptions: []string{"*.Sub.Blocked.TEST.", "*.sub.blocked.test"}}
	input := serviceInput{Config: services.Default(), Selection: sel}
	input.DNS.Enabled = true
	input.DNS.Interface = "lan0"
	input.DNS.Address = "10.2.0.4"
	input.DNS.SecurityFeed = &feed.Filter{SHA256: old, Values: []string{"injected.test"}}
	save := func(rev string, status int) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPut, "/api/v1/services/config", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("If-Match", rev)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status || strings.Contains(w.Body.String(), "injected.test") || strings.Contains(w.Body.String(), `"values"`) {
			t.Fatalf("save: %d %s", w.Code, w.Body.String())
		}
	}
	save(`"1"`, 200)
	sel.Exceptions = []string{"*"}
	save(`"2"`, 422)
	before, err := s.Store.ReadServices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := before.Config.DNS.SecurityFeed
	if f == nil || f.Values[0] != "blocked.test" || len(f.Exceptions) != 1 || f.Exceptions[0] != "*.sub.blocked.test" {
		t.Fatal("incorrect selection", f)
	}
	dir, err := os.MkdirTemp("/tmp", "gfw-dns-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s.AgentSocket = socket
	var calls atomic.Int32
	var pending, fail atomic.Bool
	remote := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/services":
			v := agent.ServicesState{Enabled: true, ConfirmedRevision: before.Revision, Confirmed: before.Config, SecurityFeed: f.Summary()}
			if pending.Load() {
				v.Pending = &agent.Record{Kind: "services"}
			}
			respond(w, 200, v)
		case "/v1/services/dns-feed":
			calls.Add(1)
			var in agent.DNSFeedUpdate
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Previous != old || in.Revision != before.Revision || in.Domains != "new.test\n" || in.SHA256 != latest {
				t.Errorf("bad agent request %+v", in)
			}
			if fail.Load() {
				respond(w, 422, map[string]string{"error": "disk full"})
				return
			}
			respond(w, 200, feed.FilterSummary{SHA256: latest, Count: 1})
		default:
			http.NotFound(w, r)
		}
	})}
	go remote.Serve(l)
	defer remote.Close()
	fixture.err = errors.New("offline")
	if err = s.refreshFeed(ctx, "system", false); err == nil || calls.Load() != 0 {
		t.Fatal("download failure changed filter")
	}
	fixture.err = nil
	fixture.entries = []feed.Entry{{Name: "domains.txt", SHA256: latest, Raw: []byte("new.test"), Normalized: []byte("new.test\n"), Count: 1}}
	pending.Store(true)
	if err = s.refreshFeed(ctx, "system", false); err != nil || calls.Load() != 0 {
		t.Fatal("changed pending settings", err)
	}
	pending.Store(false)
	fail.Store(true)
	s.syncDNSFeed(ctx)
	draft, err := s.Store.ReadServices(ctx)
	if err != nil || s.feed.dnsIssue() == "" || draft.Config.DNS.SecurityFeed.SHA256 != old {
		t.Fatal("failed agent update replaced fallback", err)
	}
	fail.Store(false)
	s.syncDNSFeed(ctx)
	after, err := s.Store.ReadServices(ctx)
	if err != nil || calls.Load() != 2 || s.feed.dnsIssue() != "" || after.Revision != before.Revision || after.Config.DNS.SecurityFeed.SHA256 != latest || after.Config.DNS.SecurityFeed.Exceptions[0] != "*.sub.blocked.test" {
		t.Fatal("refresh did not preserve preferences", err)
	}
	sel.Enabled = false
	sel.Exceptions = []string{"*.sub.blocked.test"}
	save(`"2"`, 200)
	off, err := s.Store.ReadServices(ctx)
	if err != nil || off.Config.DNS.SecurityFeed != nil || off.Config.DNS.FeedAuto || len(off.Config.DNS.FeedExceptions) != 1 {
		t.Fatal("disable lost exceptions", err)
	}
}

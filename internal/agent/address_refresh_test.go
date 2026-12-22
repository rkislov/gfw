package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/xdpguard"
)

func TestSourceRefreshGuard(t *testing.T) {
	m, b, _ := testManager(t)
	base := req("original")
	base.Config.AddressGroups = []policy.AddressGroup{{ID: "clients", Name: "Clients", Family: "ipv4", Sources: []policy.AddressSource{
		{Kind: "https", Name: "https://example.org/ips", IntervalMinutes: 30, Count: 1, Data: []byte{32, 192, 0, 2, 1}},
		{Kind: "file", Name: "local.txt", Count: 1, Data: []byte{32, 192, 0, 2, 2}},
	}}}
	if _, err := m.Apply(base); err != nil {
		t.Fatal(err)
	}
	next := req("scheduled")
	next.Revision = 2
	next.Config = policy.Canonical(base.Config)
	sources := next.Config.AddressGroups[0].Sources
	sources[0].Data[4] = 3
	if _, err := m.RefreshSources(next); !errors.Is(err, ErrConflict) {
		t.Fatal("pending update accepted")
	}
	if _, err := m.Confirm(base.ID); err != nil {
		t.Fatal(err)
	}
	for _, test := range []func(*policy.Config){
		func(c *policy.Config) { c.Stateful = !c.Stateful },
		func(c *policy.Config) { c.AddressGroups[0].Sources[1].Data[4]++ },
		func(c *policy.Config) { c.AddressGroups[0].Sources[0].IntervalMinutes++ },
		func(c *policy.Config) { c.AddressGroups[0].Sources[0].Name = "https://example.org/new" },
	} {
		other := next
		other.Config = policy.Canonical(next.Config)
		test(&other.Config)
		if _, err := m.RefreshSources(other); !errors.Is(err, ErrConflict) {
			t.Fatal("unapproved change", err)
		}
	}
	before := b.live
	b.ambiguous = true
	if _, err := m.RefreshSources(next); err == nil || b.live != before || m.j.ConfirmedRevision != 1 {
		t.Fatal("failed refresh not rolled back", err)
	}
	next.ID = "retry-002"
	if r, err := m.RefreshSources(next); err != nil || r.Status != "confirmed" || m.j.ConfirmedRevision != 2 || m.j.Pending != nil || !strings.Contains(b.live.Rules, "192.0.2.3/32") {
		t.Fatal(r, err)
	}
}

type testSourceXDP struct {
	live   xdpguard.Config
	checks int
}

func (x *testSourceXDP) Preflight(xdpguard.Config, string) error { x.checks++; return nil }

func (*testSourceXDP) Check(xdpguard.Config, string) error          { return nil }
func (x *testSourceXDP) Activate(c xdpguard.Config, _ string) error { x.live = c; return nil }
func (*testSourceXDP) Verify(xdpguard.Config, string) error         { return nil }
func (*testSourceXDP) Ports() ([]xdpguard.Port, error)              { return nil, nil }
func (*testSourceXDP) Deactivate() error                            { return nil }

func TestLargeXDPSnapshot(t *testing.T) {
	m, b, _ := testManager(t)
	b.live = Snapshot{true, "test"}
	m.j.Confirmed = &b.live
	fw := policy.Default()
	fw.Zones[1].Interfaces = []string{"wan0"}
	m.j.FirewallConfig = &fw
	x := &testSourceXDP{}
	m.SetXDPBackend(x)
	h := Handler(m)
	for i, count := range []int{179622, 350000} {
		var raw strings.Builder
		for n := 0; n < count-1; n++ {
			fmt.Fprintf(&raw, "10.%d.%d.%d/32\n", n>>16, (n>>8)&255, n&255)
		}
		raw.WriteString("2001:db8::1/128\n")
		filter, err := feed.NewFilter("ip", strings.Repeat("a", 64), []byte(raw.String()), []string{"192.0.2.1"})
		if err != nil {
			t.Fatal(err)
		}
		req := XDPRequest{ID: fmt.Sprintf("large-%04d", i), Revision: int64(i), TimeoutSeconds: 120, Config: xdpguard.Config{Interfaces: []string{"wan0"}, Mode: "generic", Match: "source", Feed: filter}}
		wire, err := json.Marshal(req)
		if err != nil || len(wire) >= xdpguard.MaxProfileRequest || i == 1 && len(wire) < 2<<20 {
			t.Fatal(err, len(wire))
		}
		t.Logf("%d entries, %d text bytes, %d wire bytes", count, raw.Len(), len(wire))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/xdp/check", bytes.NewReader(wire)))
		if w.Code != 200 || x.checks != i+1 || m.j.Pending != nil || m.j.XDPRevision != int64(i) || (i == 0 && x.live.Feed != nil) || (i == 1 && len(x.live.Feed.Values) != 179622) {
			t.Fatal("preflight changed state", w.Code, w.Body.String())
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/xdp/apply", bytes.NewReader(wire)))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		j, err := m.disk.load()
		if err != nil || j.Version < 15 || !slices.Equal(j.Pending.XDP.Target.Feed.Values, filter.Values) || !slices.Equal(x.live.Feed.Exceptions, filter.Exceptions) {
			t.Fatal("restart data", err)
		}
		if i == 0 {
			if _, err = m.Confirm(req.ID); err != nil {
				t.Fatal(err)
			}
		} else if _, err = m.Rollback(req.ID); err != nil || len(x.live.Feed.Values) != 179622 {
			t.Fatal("rollback", err)
		}
	}
}

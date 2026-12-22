package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/metrics"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/xdpguard"
)

func TestHistoryCursorAndCounterPrecision(t *testing.T) {
	s := New(nil, "fixture", "")
	for i := 1; i <= 70; i++ {
		s.metricHistory.add(metrics.Sample{UptimeMS: int64(i) * 2000, XDP: &metrics.XDP{Ports: []metrics.XDPPort{{Name: "eth0", Passed: 9007199254740993}}}}, nil)
	}
	for _, tc := range []struct {
		cursor string
		reset  bool
		num    int
	}{{"", true, 62}, {"100", true, 62}, {"138000", false, 1}, {"140000", false, 0}, {"150000", true, 62}} {
		w := httptest.NewRecorder()
		s.metricsHistory(w, httptest.NewRequest("GET", "/api/v1/metrics/history?after="+tc.cursor, nil))
		var v struct {
			Reset   bool
			Samples []metrics.Sample
		}
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Reset != tc.reset || len(v.Samples) != tc.num {
			t.Fatal(tc, err)
		}
		if tc.num > 0 && !strings.Contains(w.Body.String(), `"passed":"9007199254740993"`) {
			t.Fatal("counter must be a string")
		}
	}
	s.metricHistory.add(metrics.Sample{UptimeMS: 2}, nil)
	if len(s.metricHistory.samples) != 1 {
		t.Fatal("reboot did not reset samples")
	}
}

func TestXDPConnectionWarning(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/xdp/check", nil)
	req.RemoteAddr = "192.0.2.13:52001"
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	cfg := xdpguard.Config{Match: "source", Feed: &feed.Filter{Values: []string{"192.0.2.0/24"}}}
	if len(xdpAccessWarnings(req, cfg)) != 1 {
		t.Fatal("missing source warning")
	}
	cfg.Feed.Exceptions = []string{"192.0.2.13/32"}
	if len(xdpAccessWarnings(req, cfg)) != 0 {
		t.Fatal("ignored exception")
	}
	cfg.Block = []string{"192.0.2.13/32"}
	if len(xdpAccessWarnings(req, cfg)) != 1 {
		t.Fatal("manual block takes precedence")
	}
	cfg.Match = "destination"
	if len(xdpAccessWarnings(req, cfg)) != 0 {
		t.Fatal("wrong direction")
	}
	cfg.Block = []string{"2001:db8::/64"}
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.TCPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:8443"))))
	if len(xdpAccessWarnings(req, cfg)) != 1 {
		t.Fatal("missing destination warning")
	}
}

func TestIDSSelectIOCInSingleSave(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "gfw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sha := strings.Repeat("a", 64)
	raw := []byte(fmt.Sprintf(`[{"type":"sha256_hash","value":"%s","source":"fixture"}]`, strings.Repeat("b", 64)))
	if err = db.RecordFeedAttempt(t.Context(), 1, "fixture", "", []feed.Entry{{Name: "iocs.json", Raw: raw, SHA256: sha, Count: 1}}); err != nil {
		t.Fatal(err)
	}
	h := New(db, "fixture", "").Handler()
	send := func(method, path, snapshot string, revision, status int) {
		t.Helper()
		body := `{"enabled":true,"mode":"ids","interfaces":["eth0"],"home_net":["10.2.0.0/24"]` + snapshot + "}"
		r := httptest.NewRequest(method, "/api/v1/ids/"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer fixture")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("If-Match", fmt.Sprintf(`"%d"`, revision))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
	}
	pick := `,"file_ioc_snapshot":"` + sha + `"`
	send("POST", "plan", pick, 1, 200)
	send("PUT", "config", pick, 1, 200)
	send("PUT", "config", pick, 1, 412)
	send("PUT", "config", `,"file_ioc_snapshot":"`+strings.Repeat("c", 64)+`"`, 2, 409)
	send("PUT", "config", `,"file_ioc_snapshot":""`, 2, 422)
	send("PUT", "config", "", 2, 200)
	v, err := db.ReadIDS(t.Context())
	if err != nil || v.Revision != 3 || v.Config.FileIOC.Count() != 1 || v.Config.FileIOC.Snapshot != sha {
		t.Fatal(err, v)
	}
}

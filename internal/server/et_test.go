package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/store"
)

type etTransport func(*http.Request) (*http.Response, error)

func (f etTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func etArchive(t *testing.T, rev int) []byte {
	return categoryArchive(t, "example", 1234, rev)
}
func categoryArchive(t *testing.T, category string, sid, rev int) []byte {
	t.Helper()
	var b bytes.Buffer
	gzipWriter := gzip.NewWriter(&b)
	w := tar.NewWriter(gzipWriter)
	data := fmt.Sprintf("alert icmp any any -> any any (msg:\"fixture\";sid:%d;rev:%d;)\n", sid, rev)
	if err := w.WriteHeader(&tar.Header{Name: "rules/" + category + ".rules", Mode: 0600, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func etServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := New(db, "fixture", "")
	if err = s.EnableFeed(filepath.Join(dir, "feed")); err != nil {
		t.Fatal(err)
	}
	return s
}
func TestETProKeyAndPin(t *testing.T) {
	s := etServer(t)
	raw := etArchive(t, 1)
	const key = "pro_test_only"
	bad := false
	s.feed.et.client.Transport = etTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "rules.emergingthreatspro.com" || req.URL.Scheme != "https" || req.URL.Path != "/"+key+"/suricata-7.0.3/etpro.rules.tar.gz" {
			t.Fatal("wrong Pro endpoint")
		}
		if bad {
			return nil, errors.New(req.URL.String())
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	h := s.Handler()
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/ids/"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", `"1"`)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), "packed") {
			t.Fatal(w.Code, "unexpected response or secret disclosure")
		}
		return w.Body.Bytes()
	}
	var result etStatus
	if err := json.Unmarshal(request("POST", "et?source=et-pro", `{"key":"`+key+`"}`, 200), &result); err != nil || !result.HasKey || result.Catalog.Counts["example"] != 1 {
		t.Fatal(err)
	}
	bad = true
	request("POST", "et?source=et-pro", "{}", 502)
	request("GET", "et?source=et-pro", "", 200)
	body := `{"enabled":true,"mode":"ids","interfaces":["eth0"],"home_net":["10.0.0.0/8"],"et":{"source":"et-pro","categories":{"example":"alert"},"digest":"` + result.Catalog.Digest + `","packed":"YQ=="}}`
	request("PUT", "config", body, 200)
	request("GET", "config", "", 200)
	draft, err := s.Store.ReadIDS(t.Context())
	if err != nil || draft.Config.ET.Count != 1 || len(draft.Config.ET.Packed) < 10 {
		t.Fatal("did not pin server-side rules")
	}
}

func TestIDSUpdateTransaction(t *testing.T) {
	s := etServer(t)
	ctx := t.Context()
	cat, err := ids.ParseET("et-open", etArchive(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := cat.Pin(map[string]string{"example": "alert"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := ids.Config{Enabled: true, Mode: "ids", Interfaces: []string{"eth0"}, HomeNet: []string{"10.0.0.0/8"}, ET: selected, AutoET: true, AutoIOC: true, Hours: 6,
		FileIOC: &ids.FileIOC{Snapshot: strings.Repeat("a", 64), Lists: map[string]string{"sha256": strings.Repeat("c", 64) + "\n"}}}
	initial, err := s.Store.SaveIDS(ctx, 1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	source := &fixtureFeed{entries: []feed.Entry{{Name: "iocs.json", Count: 1, SHA256: strings.Repeat("b", 64), Raw: []byte(`[{"type":"sha256_hash","value":"` + strings.Repeat("d", 64) + `"}]`)}}}
	s.feed.client = source
	s.feed.settings.Key = "fixture-secret"
	var downloads int
	raw := etArchive(t, 2)
	s.feed.et.client.Transport = etTransport(func(req *http.Request) (*http.Response, error) {
		downloads++
		if req.URL.Host != "rules.emergingthreats.net" {
			t.Fatal(req.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	source.err = errors.New("offline")
	var result idsUpdate
	if changed, e := s.refreshIDS(ctx, initial, &result); e == nil || changed || result.ET.Error != "" || !result.ET.Checked || result.IOC.Error == "" {
		t.Fatal("updated despite failed IOC fetch")
	}
	source.err = nil
	dir, err := os.MkdirTemp("/tmp", "et-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "agent")
	ln, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	var confirm, rollback atomic.Bool
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/ids":
			out.Encode(agent.IDSState{Enabled: true, Confirmed: true, ConfirmedRevision: 2, Runtime: ids.Status{Running: true}})
		case "/v1/ids/apply":
			var in agent.IDSRequest
			if e := json.NewDecoder(r.Body).Decode(&in); e != nil || in.AutoFrom != 2 || in.Config.ET.Digest == cat.Digest || in.Config.FileIOC.Snapshot != source.entries[0].SHA256 {
				t.Error("wrong candidate")
			}
			out.Encode(agent.Record{ID: in.ID, Status: "pending"})
		default:
			parts := strings.Split(r.URL.Path, "/")
			if parts[4] == "rollback" {
				rollback.Store(true)
				out.Encode(agent.Record{ID: parts[3], Status: "rolled_back"})
				return
			}
			if !confirm.Load() {
				w.WriteHeader(409)
				return
			}
			out.Encode(agent.Record{ID: parts[3], Status: "confirmed"})
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	if changed, e := s.refreshIDS(ctx, initial, &idsUpdate{}); e == nil || changed || !rollback.Load() {
		t.Fatal("confirmation failure did not roll back")
	}
	prior, e := s.Store.ReadIDS(ctx)
	if e != nil || prior.Revision != 2 || prior.Config.ET.Digest != cat.Digest || prior.Config.FileIOC.Snapshot != cfg.FileIOC.Snapshot {
		t.Fatal("lost old data")
	}
	confirm.Store(true)
	s.checkIDSUpdate(ctx)
	current, e := s.Store.ReadIDS(ctx)
	if e != nil || current.Revision != 3 || current.Config.ET.Digest == cat.Digest || current.Config.FileIOC.Snapshot != source.entries[0].SHA256 {
		t.Fatal("failed to publish update", e)
	}
	s.checkIDSUpdate(ctx)
	if _, e = s.Store.SaveIDS(ctx, 3, cfg); e != nil {
		t.Fatal(e)
	}
	s.checkIDSUpdate(ctx)
	if downloads != 3 {
		t.Fatal("unexpected download after success or unconfirmed draft", downloads)
	}
}

func TestRebuildLegacyETOnlyWithSameArchive(t *testing.T) {
	s := etServer(t)
	raw := etArchive(t, 1)
	cat, err := ids.ParseET("et-open", raw)
	if err != nil {
		t.Fatal(err)
	}
	old, err := cat.Pin(map[string]string{"example": "alert"})
	if err != nil {
		t.Fatal(err)
	}
	old.Dependencies = nil
	for _, tc := range []struct {
		archive []byte
		rebuild bool
	}{{etArchive(t, 2), false}, {raw, true}} {
		if err = s.feed.et.vault.Put("et-open", etCache{Archive: tc.archive}); err != nil {
			t.Fatal(err)
		}
		out, err := s.resolveET(old, old)
		if err != nil || out.Digest != old.Digest || (out.Dependencies != nil) != tc.rebuild {
			t.Fatal(err, tc.rebuild)
		}
	}
}

func TestPTUpdatePreservesCatalog(t *testing.T) {
	s := etServer(t)
	m := s.feed.et
	et := etArchive(t, 1)
	pt := categoryArchive(t, "ptopen-tools", 10101010, 1)
	broken := false
	m.client.Transport = etTransport(func(req *http.Request) (*http.Response, error) {
		raw := et
		if req.URL.Host == "ptrules.com" {
			if req.URL.String() != "https://ptrules.com/files/ptopen.rules.tar.gz" || req.Header.Get("Authorization") != "" || req.Header.Get("Referer") != "" {
				t.Fatal("unexpected PT request")
			}
			if broken {
				return nil, errors.New("offline")
			}
			raw = pt
		} else if req.URL.Host != "rules.emergingthreatspro.com" {
			t.Fatal("unexpected source")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	_, cat, e := m.download(t.Context(), "et-pro", "test-only", true)
	if e != nil {
		t.Fatal(e)
	}
	old, e := s.resolveET(&ids.Subscription{Source: "et-pro", Digest: cat.Digest, Categories: map[string]string{"example": "drop", "ptopen-tools": "alert"}}, nil)
	if e != nil || old.Count != 2 {
		t.Fatal(e)
	}
	broken = true
	et = etArchive(t, 2)
	if _, e = s.nextET(t.Context(), old); e == nil {
		t.Fatal("partial download accepted")
	}
	saved, e := m.load("et-pro")
	if e != nil || saved.Summary.Digest != old.Digest || !bytes.Equal(saved.PT, pt) {
		t.Fatal("lost cached snapshot")
	}
	broken = false
	next, e := s.nextET(t.Context(), old)
	if e != nil || next == nil || next.Count != 2 || next.Digest == old.Digest || next.Categories["example"] != "drop" || next.Categories["ptopen-tools"] != "alert" {
		t.Fatal("selection changed", e)
	}
}

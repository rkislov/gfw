package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTrip map[string]string

func (rt roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	b, ok := rt[r.URL.String()]
	code := 200
	if !ok {
		code = 404
	}
	return &http.Response{StatusCode: code, ContentLength: int64(len(b)), Body: io.NopCloser(strings.NewReader(b)), Header: make(http.Header)}, nil
}
func signed(t *testing.T, rt roundTrip, p Platform, key ed25519.PrivateKey) {
	t.Helper()
	name := p.name(p.Version)
	body := "test package " + p.Version
	sums := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(body)), name)
	rt[asset(p.Version, name)] = body
	rt[asset(p.Version, "SHA256SUMS")] = sums
	rt[asset(p.Version, "SHA256SUMS.sig")] = string(ed25519.Sign(key, []byte(sums)))
}
func TestCatalog(t *testing.T) {
	if len(publicKey()) != 32 {
		t.Fatal("missing key")
	}
	p := Platform{"altp11", "aarch64", "0.22.7-dev.19", "1"}
	pub, priv, _ := ed25519.GenerateKey(nil)
	rt := roundTrip{apiURL + "/latest": `{"tag_name":"v0.22.6"}`, apiURL + "?per_page=100": `[{"tag_name":"v0.22.7-dev.9","prerelease":true},{"tag_name":"v0.22.7-dev.20","prerelease":true},{"tag_name":"v0.22.7-dev.19.1","prerelease":true},{"tag_name":"v9.0.0","draft":true},{"tag_name":"v../bad"}]`}
	g := github{client: &http.Client{Transport: rt}, key: pub}
	ctx := context.Background()
	if c, e := g.check(ctx, "stable", p); e != nil || c != nil {
		t.Fatal("downgrade", e)
	}
	if _, e := g.check(ctx, "preview", p); e == nil {
		t.Fatal("unsigned release")
	}
	n := p
	n.Version = "0.22.7-dev.20"
	signed(t, rt, n, priv)
	c, e := g.check(ctx, "preview", p)
	if e != nil || c.Version != n.Version || c.Name != "gfw-0.22.7-dev.20-1.altp11.aarch64.rpm" {
		t.Fatal(c, e)
	}
	if e = g.download(ctx, *c, t.TempDir()); e != nil {
		t.Fatal(e)
	}
	rt[asset(c.Version, c.Name)] += "x"
	if e = g.download(ctx, *c, t.TempDir()); e == nil {
		t.Fatal("tampered package")
	}
	rt[asset(c.Version, "SHA256SUMS")] += "x"
	if _, e = g.check(ctx, "preview", p); e == nil {
		t.Fatal("modified manifest")
	}
	signed(t, rt, n, priv)
	rt[asset(c.Version, "SHA256SUMS.sig")] = string(ed25519.Sign(priv, []byte("other")))
	if _, e = g.check(ctx, "preview", p); e == nil {
		t.Fatal("bad signature")
	}
	rt[apiURL+"/latest"] = `{"tag_name":"v0.22.7"}`
	n.Version = "0.22.7"
	signed(t, rt, n, priv)
	if c, e = g.check(ctx, "stable", p); e != nil || c.Version != n.Version {
		t.Fatal(c, e)
	}
	if !newer("0.22.7-rc.1", "0.22.7-dev.20") || newer("0.22.7-dev.99", "0.22.7") || newer("v1.0.0", "0.22.7") {
		t.Fatal("version order")
	}
}
func TestPlatforms(t *testing.T) {
	for _, target := range []string{"altp10", "altp11", "ubuntu26.04", "debian13"} {
		for _, arch := range []string{"amd64", "arm64"} {
			pa := arch
			if strings.HasPrefix(target, "alt") {
				pa = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
			}
			p, e := parsePackage("gfw 0.22.7~dev.20-1."+target+" "+pa, arch)
			if e != nil || p.Version != "0.22.7-dev.20" || p.Target != target || p.Arch != pa {
				t.Fatal(p, e)
			}
			if target == "debian13" && p.name(p.Version) != "gfw_0.22.7-dev.20-1.debian13_"+arch+".deb" {
				t.Fatal(p.name(p.Version))
			}
			if _, e = parsePackage("gfw 0.22.7~dev.20-1."+target+" "+pa, "other"); e == nil {
				t.Fatal("bad arch")
			}
		}
	}
}

type machine struct {
	p       Platform
	log     []string
	fail    string
	unready bool
}

func (h *machine) step(name string) error {
	h.log = append(h.log, name)
	if h.fail == name {
		return errors.New("failed " + name)
	}
	return nil
}
func (h *machine) current() (Platform, error) { return h.p, nil }
func (h *machine) prepare(g github, p Platform, c Candidate) (Candidate, error) {
	return Candidate{Version: p.Version, Name: p.name(p.Version)}, h.step("prepare")
}
func (h *machine) lock() (io.Closer, error) {
	return io.NopCloser(strings.NewReader("")), h.step("lock")
}
func (h *machine) services(action string) error                    { return h.step(action) }
func (h *machine) snapshot(actor, password string) (string, error) { return "copy", h.step("backup") }
func (h *machine) restore(id string) error {
	if id != "copy" {
		return errors.New("wrong copy")
	}
	return h.step("restore")
}
func (h *machine) install(c Candidate, undo bool) error {
	h.p.Version = c.Version
	if undo {
		return h.step("downgrade")
	}
	return h.step("upgrade")
}
func (h *machine) ready(c Candidate) bool { return !h.unready }
func TestUpdateTransaction(t *testing.T) {
	for _, mode := range []string{"confirm", "timeout", "manual", "crash", "backup", "upgrade", "prepare", "lock"} {
		t.Run(mode, func(t *testing.T) {
			h := &machine{p: Platform{"ubuntu26.04", "amd64", "0.22.7-dev.20", "1"}, fail: mode}
			dir, run := t.TempDir(), t.TempDir()
			m, e := open(dir, run, h, github{})
			if e != nil {
				t.Fatal(e)
			}
			now := time.Now()
			m.now = func() time.Time { return now }
			m.restart = func() {}
			n := Candidate{Version: "0.22.7-dev.21", Name: "new.deb", SHA: "abc"}
			m.Candidate = &n
			m.Checked = now
			in := request{Version: n.Version, SHA: "abc", Channel: "stable", Seconds: 60, Password: "fixture-password"}
			m.Lock()
			if e = m.begin(in, "user"); e != nil {
				t.Fatal(e)
			}
			if m.begin(in, "user") == nil {
				t.Fatal("parallel update")
			}
			m.Unlock()
			for end := time.Now().Add(4 * time.Second); ; {
				m.Lock()
				active := m.Pending != nil && m.Pending.Phase == "download"
				m.Unlock()
				if !active {
					break
				}
				if time.Now().After(end) {
					t.Fatal("worker stuck")
				}
				time.Sleep(time.Millisecond)
			}
			raw, e := os.ReadFile(filepath.Join(dir, "state.json"))
			if e != nil || strings.Contains(string(raw), in.Password) {
				t.Fatal("unsafe state")
			}
			if mode == "backup" || mode == "lock" || mode == "prepare" {
				if m.Pending != nil || strings.Contains(strings.Join(h.log, " "), "upgrade") {
					t.Fatal(h.log)
				}
				return
			}
			if mode != "upgrade" {
				if m.Pending == nil || m.Pending.Phase != "pending" || m.Pending.Backup != "copy" {
					t.Fatal(h.log)
				}
				id := m.Pending.ID
				if m.decide("wrong", "user", true) == nil {
					t.Fatal("wrong transaction accepted")
				}
				h.unready = true
				if m.decide(id, "user", true) == nil {
					t.Fatal("unready agent")
				}
				h.unready = false
				switch mode {
				case "confirm":
					e = m.decide(id, "user", true)
				case "manual":
					e = m.decide(id, "user", false)
				case "timeout":
					now = now.Add(time.Minute)
					if m.decide(id, "user", true) == nil {
						t.Fatal("late confirmation")
					}
				case "crash":
					m.guard.Close()
					m, e = open(dir, run, h, github{})
				}
				if e != nil {
					t.Fatal(e)
				}
				if e = m.tick(); e != nil {
					t.Fatal(e)
				}
			}
			if m.Pending != nil {
				t.Fatal("still pending")
			}
			if _, e = os.Stat(filepath.Join(run, "locked")); !os.IsNotExist(e) {
				t.Fatal("writes still locked")
			}
			if mode == "confirm" {
				if h.p.Version != n.Version {
					t.Fatal(h.log)
				}
			} else if h.p.Version != "0.22.7-dev.20" || !strings.HasSuffix(strings.Join(h.log, " "), "stop downgrade restore start") {
				t.Fatal(h.log)
			}
		})
	}
}
func TestUpdateInput(t *testing.T) {
	h := &machine{}
	m, _ := open(t.TempDir(), t.TempDir(), h, github{})
	req := httptest.NewRequest("POST", "/install", strings.NewReader(`{"url":"https://other.invalid"}`))
	req.Header.Set("X-GFW-Actor", "admin")
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	req = httptest.NewRequest("GET", "/state", nil)
	req.Header.Set("X-GFW-Actor", "admin")
	w = httptest.NewRecorder()
	m.ServeHTTP(w, req)
	var v map[string]any
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v["channel"] != "stable" {
		t.Fatal(w.Body.String())
	}
}

func TestRecoveryKeepsUndoKeyForRetry(t *testing.T) {
	dir, run := t.TempDir(), t.TempDir()
	h := &machine{fail: "downgrade"}
	m, e := open(dir, run, h, github{})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.transition(&transaction{Phase: "installing", Backup: "copy"}, "admin", "install"); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "undo.key")
	if e = os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = open(dir, run, h, github{}); e == nil {
		t.Fatal("expected failure")
	}
	if _, e = os.Stat(path); e != nil {
		t.Fatal("missing recovery key", e)
	}
	h.fail = ""
	if _, e = open(dir, run, h, github{}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("remaining recovery key")
	}
}

func TestPublicCatalog(t *testing.T) {
	if os.Getenv("GFW_CHECK_PUBLIC_RELEASES") != "1" {
		t.Skip("opt in to public GitHub access")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	for _, channel := range []string{"stable", "preview"} {
		c, e := githubClient().check(ctx, channel, Platform{"ubuntu26.04", "amd64", "0.22.7-dev.20", "1"})
		if e != nil {
			t.Fatal(channel, e)
		}
		t.Log(channel, "newer signed build:", c != nil)
	}
}

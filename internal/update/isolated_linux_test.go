package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	syncatomic "sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/pki"
	"github.com/rkislov/gfw/internal/store"
)

func TestIsolatedPackage(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Getenv("GFW_DPKG_LAB") != "1" {
		t.Skip("run scripts/qualification/update.sh")
	}
	if _, err := os.Stat("/lab/update.test"); err != nil {
		t.Fatal("missing isolated runner")
	}
	must := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	dir := "/var/lib/gfw"
	db, e := store.Open(dir + "/gfw.db")
	must(e)
	must(db.Close())
	users, e := identity.Open(dir + "/identity")
	must(e)
	users.Close()
	ca, e := pki.Open(dir + "/pki")
	must(e)
	ca.Close()
	must(os.WriteFile(dir+"/admin.token", []byte("original"), 0600))
	must(exec.Command("chown", "-R", "gfw:gfw", dir).Run())
	rt := roundTrip{}
	pub, key, _ := ed25519.GenerateKey(nil)
	p, e := installed()
	must(e)
	t.Log("installed", p)
	for _, v := range []string{"0.22.7-dev.20", "0.22.7-dev.20.1"} {
		name := p.name(v)
		b, e := os.ReadFile("/tmp/" + v + ".deb")
		must(e)
		sums := fmt.Sprintf("%x  %s\n", sha256.Sum256(b), name)
		rt[asset(v, name)] = string(b)
		rt[asset(v, "SHA256SUMS")] = sums
		rt[asset(v, "SHA256SUMS.sig")] = string(ed25519.Sign(key, []byte(sums)))
	}
	rt[apiURL+"?per_page=100"] = `[{"tag_name":"v0.22.7-dev.20.1","prerelease":true}]`
	var transport http.RoundTripper = rt
	timeout := time.Minute
	var requests syncatomic.Int32
	slow := os.Getenv("GFW_SLOW_UPDATE") == "1"
	if slow {
		timeout = 8 * time.Minute
		v := "0.22.7-dev.20.1"
		url := asset(v, p.name(v))
		data := rt[url]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			i := requests.Add(1)
			offset := int(i-1) << 20
			if i > 3 || i == 1 && r.Header.Get("Range") != "" || i > 1 && r.Header.Get("Range") != fmt.Sprintf("bytes=%d-", offset) {
				t.Errorf("unexpected request %d %v", i, r.Header)
				w.WriteHeader(400)
				return
			}
			t.Logf("request %d from byte %d of %d", i, offset, len(data))
			w.Header().Set("Content-Length", strconv.Itoa(len(data)-offset))
			if i > 1 {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(data)-1, len(data)))
				w.WriteHeader(http.StatusPartialContent)
			}
			// End the first two responses early. The last transfer alone takes >4 min.
			end := len(data)
			if i < 3 {
				end = offset + (1 << 20)
			}
			for pos := offset; pos < end; pos += 16 << 10 {
				time.Sleep(time.Second / 8)
				if _, err := io.WriteString(w, data[pos:min(pos+(16<<10), end)]); err != nil {
					return
				}
			}
		}))
		defer srv.Close()
		transport = labTransport{rt, url, srv.URL}
	}
	m, e := open(stateDir, runDir, system{stateDir}, github{client: &http.Client{Transport: transport}, key: pub})
	must(e)
	m.restart = func() { t.Error("unexpected restart") }
	must(m.check(context.Background(), "preview"))
	m.Lock()
	must(m.begin(request{Channel: "preview", Version: m.Candidate.Version, SHA: m.Candidate.SHA, Password: "only-lab-generated", Seconds: 60}, "test"))
	m.Unlock()
	for end := time.Now().Add(timeout); ; {
		if time.Now().After(end) {
			t.Fatal("timeout")
		}
		time.Sleep(100 * time.Millisecond)
		m.Lock()
		if m.Pending == nil {
			t.Fatal("install did not finish", m.History)
		}
		if m.Pending.Phase == "pending" {
			m.Unlock()
			break
		}
		m.Unlock()
	}
	p, e = installed()
	must(e)
	t.Log("upgraded", p)
	if slow && requests.Load() != 3 {
		t.Fatal("missing resumption")
	}
	if p.Version != "0.22.7-dev.20.1" {
		t.Fatal(p)
	}
	must(os.WriteFile(dir+"/admin.token", []byte("changed"), 0600))
	m.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	must(m.tick())
	p, e = installed()
	must(e)
	t.Log("rolled back", p)
	b, e := os.ReadFile(dir + "/admin.token")
	must(e)
	if string(b) != "original" || p.Version != "0.22.7-dev.20" || m.Pending != nil {
		t.Fatal("rollback failed")
	}
}

type labTransport struct {
	roundTrip
	assetURL, serverURL string
}

func (l labTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != l.assetURL {
		return l.roundTrip.RoundTrip(req)
	}
	local, err := http.NewRequestWithContext(req.Context(), req.Method, l.serverURL, nil)
	if err != nil {
		return nil, err
	}
	local.Header = req.Header.Clone()
	return http.DefaultTransport.RoundTrip(local)
}

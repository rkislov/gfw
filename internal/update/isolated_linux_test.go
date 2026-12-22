package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/pki"
	"github.com/rkislov/gfw/internal/store"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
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
	for _, v := range []string{"0.22.7-dev.20", "0.22.7-dev.21"} {
		name := p.name(v)
		b, e := os.ReadFile("/tmp/" + v + ".deb")
		must(e)
		sums := fmt.Sprintf("%x  %s\n", sha256.Sum256(b), name)
		rt[asset(v, name)] = string(b)
		rt[asset(v, "SHA256SUMS")] = sums
		rt[asset(v, "SHA256SUMS.sig")] = string(ed25519.Sign(key, []byte(sums)))
	}
	rt[apiURL+"?per_page=100"] = `[{"tag_name":"v0.22.7-dev.21","prerelease":true}]`
	m, e := open(stateDir, runDir, system{stateDir}, github{&http.Client{Transport: rt}, pub})
	must(e)
	m.restart = func() { t.Error("unexpected restart") }
	must(m.check(context.Background(), "preview"))
	m.Lock()
	must(m.begin(request{Channel: "preview", Version: m.Candidate.Version, SHA: m.Candidate.SHA, Password: "only-lab-generated", Seconds: 60}, "test"))
	m.Unlock()
	for end := time.Now().Add(60 * time.Second); ; {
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
	if p.Version != "0.22.7-dev.21" {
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

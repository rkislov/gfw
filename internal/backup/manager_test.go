package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/pki"
	"github.com/rkislov/gfw/internal/store"
)

const password = "example-long-passphrase"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T) *manager {
	t.Helper()
	dir := t.TempDir()
	panel := filepath.Join(dir, "panel")
	agent := filepath.Join(dir, "agent")
	etc := filepath.Join(dir, "etc")
	for _, sub := range []string{panel, agent, filepath.Join(etc, "gfw/tls")} {
		must(t, os.MkdirAll(sub, 0700))
	}
	db, e := store.Open(filepath.Join(panel, "gfw.db"))
	must(t, e)
	must(t, db.LogAudit(context.Background(), "test", 1))
	must(t, db.Close())
	users, e := identity.Open(filepath.Join(panel, "identity"))
	must(t, e)
	users.Close()
	ca, e := pki.Open(filepath.Join(panel, "pki"))
	must(t, e)
	ca.Close()
	for _, rel := range []string{"agent.env", "tls/server.crt", "tls/server.key", "vpn-auth.key"} {
		must(t, os.WriteFile(filepath.Join(etc, "gfw", rel), []byte("test"), 0600))
	}
	must(t, os.WriteFile(filepath.Join(panel, "admin.token"), []byte("before"), 0600))
	l := layout{map[string]string{"panel": panel, "agent": agent, "etc": etc}, -1, func(im *image, write bool) error {
		if write {
			if !im.Undo {
				if err := reconcilePanel(im.Files, panel); err != nil {
					return err
				}
			}
			return install(im.Files, "panel", panel, -1)
		}
		return collect(im, "panel", panel)
	}}
	m, e := open(filepath.Join(dir, "backup"), l)
	must(t, e)
	m.services = func(string) error { return nil }
	m.ready = func() bool { return true }
	return m
}
func TestBackupRealSchemaWAL(t *testing.T) {
	m := fixture(t)
	db, e := store.Open(filepath.Join(m.layout.dirs["panel"], "gfw.db"))
	must(t, e)
	cfg, e := db.Read(context.Background())
	must(t, e)
	_, e = db.Save(context.Background(), cfg.Revision, cfg.Config)
	must(t, e)
	im, e := m.layout.capture()
	must(t, e)
	must(t, db.Close())
	if im.Revisions["Правила"] != 2 {
		t.Fatal(im.Revisions)
	}
	k, e := derive(password, nil)
	must(t, e)
	data, e := seal(im.Files, k, m.signing)
	must(t, e)
	if bytes.Contains(data, []byte("admin.token")) {
		t.Fatal("plaintext")
	}
	if _, err := unseal(data, "wrong-password", nil, m.trust...); err == nil {
		t.Fatal("wrong password")
	}
	if _, err := unseal(data, password, nil, ed25519.PublicKey(random(32))); err == nil {
		t.Fatal("untrusted")
	}
	data[40] ^= 1
	if _, err := unseal(data, password, nil, m.trust...); err == nil {
		t.Fatal("tampered")
	}
	for _, p := range []string{"panel/../etc/shadow", "etc/gfw/../../passwd", "agent/captures/x", "agent/openvpn/logs/foo", "panel/identity/secrets/../../evil", "/etc/gfw/agent.env", "agent/services/secret.db"} {
		if allowed(p) {
			t.Fatal(p)
		}
	}
}
func TestRestoreConfirmExpiryAndCrash(t *testing.T) {
	m := fixture(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	k, e := derive(password, nil)
	must(t, e)
	must(t, m.create("manual", "admin", k))
	entry := m.Entries[0]
	if _, e := m.verified(entry.ID, password); e != nil || m.Pending != nil {
		t.Fatal("read-only verification", e)
	}
	if _, e := m.verified(entry.ID, password+"wrong"); e == nil {
		t.Fatal("wrong password accepted")
	}
	token := filepath.Join(m.layout.dirs["panel"], "admin.token")
	verify := func(s string) {
		t.Helper()
		b, e := os.ReadFile(token)
		must(t, e)
		if string(b) != s {
			t.Fatalf("got %q", b)
		}
	}
	must(t, os.WriteFile(token, []byte("after"), 0600))
	if _, e = m.restore(entry.ID, "admin", "wrong-password", 60); e == nil {
		t.Fatal("wrong password")
	}
	verify("after")
	for _, scenario := range []string{"timeout", "crash", "damaged-undo", "start-error", "confirm"} {
		t.Run(scenario, func(t *testing.T) {
			fn, e := m.restore(entry.ID, "admin", password, 60)
			must(t, e)
			if scenario == "start-error" {
				m.services = func(action string) error {
					if action == "start" {
						m.services = func(string) error { return nil }
						return errors.New("test failure")
					}
					return nil
				}
			}
			fn()
			if scenario == "start-error" {
				verify("after")
				if m.Pending != nil {
					t.Fatal(m.Pending)
				}
				return
			}
			verify("before")
			if m.confirm("wrong", "admin") == nil {
				t.Fatal("wrong confirmation ID")
			}
			switch scenario {
			case "timeout":
				now = now.Add(time.Minute)
				if m.confirm(m.Pending.ID, "admin") == nil {
					t.Fatal("expired")
				}
				must(t, m.tick())
			case "damaged-undo":
				path := m.path("undo.gfw")
				good, err := os.ReadFile(path)
				must(t, err)
				must(t, os.WriteFile(path, good[:len(good)/2], 0600))
				run := m.services
				m.services = func(string) error { t.Fatal("services stopped before verification"); return nil }
				if m.rollback("watchdog") == nil || m.Pending == nil || m.Pending.Phase != "rollback" {
					t.Fatal("expected retryable rollback")
				}
				verify("before")
				m.services = run
				must(t, os.WriteFile(path, good, 0600))
				must(t, m.tick())
			case "crash":
				n, err := open(m.dir, m.layout)
				must(t, err)
				n.services = m.services
				n.ready = m.ready
				n.now = m.now
				m = n
				must(t, m.rollback("restart"))
			case "confirm":
				m.ready = func() bool { return false }
				if m.confirm(m.Pending.ID, "admin") == nil {
					t.Fatal("agent not ready")
				}
				m.ready = func() bool { return true }
				must(t, m.confirm(m.Pending.ID, "admin"))
				now = now.Add(2 * time.Minute)
				must(t, m.tick())
				verify("before")
				return
			}
			verify("after")
			if m.Pending != nil || m.Undo != nil {
				t.Fatal("rollback incomplete")
			}
		})
	}
}
func TestScheduleRetentionAndPrivateState(t *testing.T) {
	m := fixture(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	must(t, m.setSchedule(Schedule{Minutes: 15, Keep: 1, Changes: true}, password, "admin"))
	must(t, m.tick())
	if len(m.Entries) != 1 || m.Entries[0].Kind != "change" {
		t.Fatal(m.View)
	}
	old := m.Entries[0].ID
	now = now.Add(15 * time.Minute)
	must(t, m.tick())
	if len(m.Entries) != 1 || m.Entries[0].Kind != "schedule" {
		t.Fatal(m.View)
	}
	if _, e := os.Stat(m.path(old + ".gfw")); !os.IsNotExist(e) {
		t.Fatal("not rotated")
	}
	r := httptest.NewRequest("GET", "/state", nil)
	r.Header.Set("X-GFW-Actor", "admin")
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	private, _ := json.Marshal(m.Automatic.Secret)
	if w.Code != 200 || strings.Contains(w.Body.String(), password) || bytes.Contains(w.Body.Bytes(), private) {
		t.Fatal("secret in response")
	}
	raw, e := m.load(m.Entries[0].ID)
	must(t, e)
	_, e = unseal(raw, password, nil, m.trust...)
	must(t, e)
	must(t, os.WriteFile(filepath.Join(m.layout.dirs["agent"], "journal.json"), []byte(`{"version":16,"pending":{}}`), 0600))
	now = now.Add(16 * time.Minute)
	if m.tick() == nil || len(m.Entries) != 1 || m.LastError == "" {
		t.Fatal("pending change accepted")
	}
}

func TestPreserveAuditAndRejectRevocationRollback(t *testing.T) {
	m := fixture(t)
	panel := m.layout.dirs["panel"]
	im, e := m.layout.capture()
	must(t, e)
	db, e := store.Open(filepath.Join(panel, "gfw.db"))
	must(t, e)
	must(t, db.LogAudit(context.Background(), "newer-event", 0))
	must(t, db.Close())
	must(t, reconcilePanel(im.Files, panel))
	must(t, install(im.Files, "panel", panel, -1))
	db, e = store.Open(filepath.Join(panel, "gfw.db"))
	must(t, e)
	events, e := db.Audit(context.Background())
	must(t, e)
	must(t, db.Close())
	if len(events) != 2 || events[0].Action != "newer-event" {
		t.Fatal(events)
	}
	path := filepath.Join(panel, "pki/pki.db")
	vault, e := openDB(path, "rw")
	must(t, e)
	_, e = vault.Exec("INSERT INTO certificates VALUES('ca','{}',x'00',x'00',NULL,1)")
	must(t, e)
	must(t, vault.Close())
	im, e = m.layout.capture()
	must(t, e)
	vault, e = openDB(path, "rw")
	must(t, e)
	_, e = vault.Exec("UPDATE certificates SET crl_number=2")
	must(t, e)
	must(t, vault.Close())
	if e = reconcilePanel(im.Files, panel); e == nil || !strings.Contains(e.Error(), "отзыв") {
		t.Fatal(e)
	}
}

func TestUpdateCheckpoint(t *testing.T) {
	m := fixture(t)
	dir := t.TempDir()
	guard, e := lockDirectory(m.dir, true)
	must(t, e)
	defer guard.Close()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/delete", strings.NewReader("{}"))
	req.Header.Set("X-GFW-Actor", "admin")
	m.ServeHTTP(w, req)
	if w.Code != 409 {
		t.Fatal(w.Code)
	}
	id, e := m.checkpoint(dir, "admin", password)
	must(t, e)
	if m.Entries[0].Kind != "update" {
		t.Fatal("retention class")
	}
	f, e := m.readCheckpoint(dir, id)
	must(t, e)
	if string(f["panel/admin.token"]) != "before" {
		t.Fatal("missing snapshot")
	}
	raw, e := m.load(id)
	must(t, e)
	_, e = unseal(raw, password, nil, m.trust...)
	must(t, e)
	must(t, os.Remove(filepath.Join(dir, "undo.key")))
	if _, e = m.readCheckpoint(dir, id); e == nil {
		t.Fatal("undo still works without key")
	}
}

func TestJournalRestoreVersions(t *testing.T) {
	for version := 20; version <= 28; version++ {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			m := fixture(t)
			path := filepath.Join(m.layout.dirs["agent"], "journal.json")
			original := []byte(`{"version":` + strconv.Itoa(version) + `,"confirmed_revision":8,"safety":{ "lan_interface": "eth1", "management_port": 8443 },"confirmed":{"exists":true},"network_confirmed":{"interfaces":[]}}`)
			must(t, os.WriteFile(path, original, 0600))
			k, err := derive(password, nil)
			must(t, err)
			must(t, m.create("manual", "admin", k))
			must(t, os.WriteFile(path, []byte(`{"version":28,"confirmed_revision":9,"safety":{"lan_interface":"eth1","management_port":8443},"confirmed":{"exists":true}}`), 0600))
			fn, err := m.restore(m.Entries[0].ID, "admin", password, 60)
			must(t, err)
			fn()
			if m.Pending == nil {
				t.Fatal("no pending restore")
			}
			must(t, m.confirm(m.Pending.ID, "admin"))
			got, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(got, original) {
				t.Fatal("journal changed during restore")
			}
		})
	}
	for _, raw := range []string{`{"version":29}`, `{"version":0}`, `{"version":28,"pending":{}}`} {
		if _, err := parseJournal([]byte(raw)); err == nil {
			t.Fatal("accepted", raw)
		}
	}
}

func TestRestoreSpaceBeforeStop(t *testing.T) {
	m := fixture(t)
	m.layout.dirs["nginx"] = "nginx"
	for _, dir := range []string{"nginx", m.dir, m.layout.dirs["panel"], m.layout.dirs["agent"], m.layout.dirs["etc"]} {
		full := errors.New("full")
		err := m.restoreSpace(files{"panel/a": {1}, "agent/a": {2}, "etc/a": {3}, "plugins/nginx.json": {4}}, func(path string, n int) error {
			if path == dir {
				if dir != m.dir && n != 1 {
					t.Fatal(path, n)
				}
				return full
			}
			return nil
		})
		if !errors.Is(err, full) {
			t.Fatal(dir, err)
		}
	}
}

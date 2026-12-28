package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/backup"
	"github.com/rkislov/gfw/internal/plugins"
)

func TestCredentialsPermissions(t *testing.T) {
	dir := t.TempDir()
	if privateCredentials(dir) {
		t.Fatal("missing files")
	}
	if e := os.Mkdir(filepath.Join(dir, "identity"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"admin.token", "identity/identity.db"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if !privateCredentials(dir) {
		t.Fatal("private files")
	}
	path := filepath.Join(dir, "admin.token")
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if privateCredentials(dir) {
		t.Fatal("group readable")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "identity/identity.db"), path); err != nil {
		t.Fatal(err)
	}
	if privateCredentials(dir) {
		t.Fatal("symlink")
	}
}
func TestArchiveDeadline(t *testing.T) {
	now := time.Now()
	view := backup.View{Schedule: backup.Schedule{Minutes: 60, Next: now.Add(-time.Minute)}, Entries: []backup.Entry{{Created: now.Add(-time.Hour)}}}
	if archiveStatus(view, now).State != "ok" {
		t.Fatal("no grace period")
	}
	if archiveStatus(view, now.Add(6*time.Minute)).State != "error" {
		t.Fatal("missed schedule")
	}
	view.Schedule.Minutes = 0
	if archiveStatus(view, now.Add(time.Hour)).State != "ok" {
		t.Fatal("manual")
	}
	view.Entries[0].Created = now.Add(time.Hour)
	if archiveStatus(view, now).State != "error" {
		t.Fatal("timestamp from future")
	}
}

func TestPanelCertificateWindow(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		start, end time.Duration
		ok         bool
	}{{-time.Hour, 0, false}, {time.Hour, 500 * time.Hour, false}, {-time.Hour, 14 * 24 * time.Hour, false}, {-time.Hour, 15 * 24 * time.Hour, true}} {
		pair := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now.Add(tc.start), NotAfter: now.Add(tc.end), DNSNames: []string{"private.example"}}}
		c := panelCertificate(pair, now)
		if (c.State == "ok") != tc.ok || strings.Contains(c.Detail, "private.example") {
			t.Fatal(c)
		}
	}
	if panelCertificate(nil, now).State == "ok" {
		t.Fatal("missing certificate")
	}
}

func TestAdminBoundary(t *testing.T) {
	s, h := setup(t)
	s.Token = ""
	if w := request(h, "POST", "/api/v1/auth/login", "{}", nil); w.Code == 200 {
		t.Fatal("empty token")
	}
	if w := request(h, "GET", "/api/v1/config", "", map[string]string{"Authorization": "Bearer "}); w.Code == 200 {
		t.Fatal("empty bearer")
	}
	for _, op := range []string{"GET /portal", "POST /portal/export", "POST /portal/admin", "GET /portal/export", "GET /plugins"} {
		method, path, _ := strings.Cut(op, " ")
		if personalOperation(httptest.NewRequest(method, "/api/v1"+path, nil)) != (op == "GET /portal" || op == "POST /portal/export") {
			t.Fatal(op)
		}
	}
	m := plugins.Manifest{ID: "test", Name: "test", API: 1, Version: 1, Kind: "traffic", Options: map[string]string{"action": "drop"}}
	if !validPlugins([]plugins.Manifest{m}) || validPlugins([]plugins.Manifest{m, m}) {
		t.Fatal("manifest identity")
	}
	m.Kind = "unknown"
	if validPlugins([]plugins.Manifest{m}) {
		t.Fatal("unexpected kind")
	}
}

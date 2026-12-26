package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/backup"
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

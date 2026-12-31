package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestQueueBackup(t *testing.T) {
	dir := t.TempDir()
	l := layout{dirs: map[string]string{"agent": dir}}
	if err := os.Mkdir(filepath.Join(dir, "traffic"), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := openDB(filepath.Join(dir, "traffic/spool.db"), "rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE spool(seq INTEGER PRIMARY KEY);
 CREATE TABLE queue_config(id INTEGER PRIMARY KEY,capacity INTEGER);
 INSERT INTO queue_config VALUES(1,10000000);
 CREATE TABLE queue_disk(id INTEGER PRIMARY KEY,limit_mib INTEGER);
 INSERT INTO queue_disk VALUES(1,8192)`); err != nil {
		t.Fatal(err)
	}
	f := files{}
	if err = l.queue(f, false); err != nil {
		t.Fatal(err)
	}
	check := func(f files, capacity, disk int) {
		t.Helper()
		if err := l.queue(f, true); err != nil {
			t.Fatal(err)
		}
		var n, m int
		if err := db.QueryRow("SELECT capacity,limit_mib FROM queue_config,queue_disk").Scan(&n, &m); err != nil || n != capacity || m != disk {
			t.Fatal(n, m, err)
		}
	}
	check(files{"queue-limit": []byte("50000")}, 50000, 8192)
	if _, err = db.Exec("UPDATE queue_disk SET limit_mib=2048"); err != nil {
		t.Fatal(err)
	}
	check(f, 10000000, 8192)
}

func TestQueueDeliveryBackupCompatibility(t *testing.T) {
	dir := t.TempDir()
	l := layout{dirs: map[string]string{"agent": dir}}
	if err := os.Mkdir(filepath.Join(dir, "traffic"), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := openDB(filepath.Join(dir, "traffic/spool.db"), "rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE spool(seq INTEGER PRIMARY KEY,n INTEGER);
 INSERT INTO spool VALUES(7,3);
 CREATE TABLE queue_config(id INTEGER PRIMARY KEY,capacity INTEGER);
 INSERT INTO queue_config VALUES(1,64000);
 CREATE TABLE queue_disk(id INTEGER PRIMARY KEY,limit_mib INTEGER);
 INSERT INTO queue_disk VALUES(1,512)`); err != nil {
		t.Fatal(err)
	}

	capture := func(want traffic.QueueConfig) files {
		t.Helper()
		f := files{}
		if err := l.queue(f, false); err != nil {
			t.Fatal(err)
		}
		var cfg traffic.QueueConfig
		if err := json.Unmarshal(f["queue-limit"], &cfg); err != nil || cfg != want {
			t.Fatal(cfg, want, err)
		}
		return f
	}
	restore := func(f files) {
		t.Helper()
		if err := l.queue(f, true); err != nil {
			t.Fatal(err)
		}
	}
	// A spool created before delivery profiles exports a balanced default.
	balanced := traffic.QueueConfig{Limit: 64000, DiskMiB: 512, Mode: traffic.Balanced}
	defaults := capture(balanced)
	restore(files{"queue-limit": []byte(`{"limit":50000,"disk_mib":1024,"queue_mode":"economy"}`)})
	economy := traffic.QueueConfig{Limit: 50000, DiskMiB: 1024, Mode: traffic.Economy}
	saved := capture(economy)
	restore(files{"queue-limit": []byte("55000")})
	capture(traffic.QueueConfig{Limit: 55000, DiskMiB: 1024, Mode: traffic.Economy})
	restore(files{"queue-limit": []byte(`{"limit":62000,"disk_mib":128}`)})
	capture(traffic.QueueConfig{Limit: 62000, DiskMiB: 128, Mode: traffic.Economy})
	restore(defaults)
	capture(balanced)
	restore(saved)
	capture(economy)
	if err = l.queue(files{"queue-limit": []byte(`{"limit":63000,"disk_mib":4096,"queue_mode":"bogus"}`)}, true); !errors.Is(err, traffic.ErrQueueLimit) {
		t.Fatal("invalid mode", err)
	}
	capture(economy)
	var n int
	if err = db.QueryRow("SELECT n FROM spool WHERE seq=7").Scan(&n); err != nil || n != 3 {
		t.Fatal("pending spool changed", n, err)
	}
	// An existing but damaged table is not a legacy spool.
	if _, err = db.Exec("DELETE FROM queue_delivery"); err != nil {
		t.Fatal(err)
	}
	if err = l.queue(files{}, false); err == nil {
		t.Fatal("missing mode row silently defaulted")
	}
}

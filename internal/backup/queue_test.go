package backup

import (
	"os"
	"path/filepath"
	"testing"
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

package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testSpool(t *testing.T) (*Collector, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spool.db")
	db, reader, err := openSpool(path)
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{db: db, reader: reader, run: "test", queue: make(chan Event, 16384), stop: func() {}}
	c.startWriter()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c, path
}

func waitFlush(t *testing.T, c *Collector) Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s, err := c.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if s.Buffered == 0 {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("flush did not finish")
	return Status{}
}

func TestSpoolDelayedWriter(t *testing.T) {
	c, _ := testSpool(t)
	held, err := c.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	for i := range 512 {
		c.enqueue(Event{Kind: []string{"rule", "new"}[i%2]})
	}
	time.Sleep(3600 * time.Millisecond)
	// Health and export reads must remain available during writer contention.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if s, err := c.Status(ctx); err != nil || s.Buffered != 512 || s.Lost != 0 {
		t.Fatal(s, err)
	}
	if batch, err := c.Peek(ctx); err != nil || len(batch.Events) > 0 {
		t.Fatal(batch.Cursor, err)
	}
	held.Close()
	c.enqueue(Event{Kind: "new"})
	s := waitFlush(t, c)
	t.Logf("queued=%d lost=%d error=%q", s.Queued, s.Lost, s.Error)
	if s.Queued != 513 || s.Lost != 0 || s.Error != "" || s.NFLOGReceived != 256 || s.ConntrackReceived != 257 {
		t.Fatal(s)
	}
}

func TestSpoolLockRetry(t *testing.T) {
	c, path := testSpool(t)
	if _, err := c.db.Exec("PRAGMA busy_timeout=30"); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err = other.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	c.note(nflogIssue, errors.New("source error"))
	for range 1024 {
		c.enqueue(Event{Kind: "update"})
	}
	until := time.Now().Add(4 * time.Second)
	for c.retries.Load() == 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	s, err := c.Status(t.Context())
	if err != nil || s.WriteRetries == 0 || !strings.Contains(s.Error, "SQLite") || s.Lost != 0 {
		t.Fatal(s, err)
	}
	if _, err = other.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	s = waitFlush(t, c)
	if s.Error != "NFLOG: source error" || s.Queued != 1024 || s.Lost != 0 || s.Evicted != 0 {
		t.Fatal(s)
	}
	c.note(nflogIssue, nil)
	for i := 1; i <= 1024; {
		b, err := c.Peek(t.Context())
		if err != nil || len(b.Events) == 0 {
			t.Fatal(err)
		}
		for _, e := range b.Events {
			if e.EventID != fmt.Sprintf("test-%d", i) {
				t.Fatal(i, e.EventID)
			}
			i++
		}
		if err = c.Ack(t.Context(), b.Cursor); err != nil {
			t.Fatal(err)
		}
	}
	if s = waitFlush(t, c); s.Queued != 0 || s.Error != "" {
		t.Fatal(s)
	}
}

func TestSpoolRetryAfterCommitAndAck(t *testing.T) {
	c, _ := testSpool(t)
	batch := []Event{{EventID: "e-1"}, {EventID: "e-2"}}
	for range 2 {
		if err := c.append(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
	}
	b, err := c.Peek(t.Context())
	if err != nil || len(b.Events) != 2 {
		t.Fatal(b.Cursor, err)
	}
	if err = c.Ack(t.Context(), b.Cursor); err != nil {
		t.Fatal(err)
	}
	if err = c.append(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	if s := waitFlush(t, c); s.Queued != 0 {
		t.Fatal(s)
	}
}

// An upgrade may start with a non-empty queue written by the old agent.
func TestSpoolMigrationAndBurst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = old.Exec(spoolSchema + ` DROP TABLE writer_checkpoint;
 INSERT INTO spool(at,body) VALUES(0,'{"event_id":"old-1","kind":"new"}');
 UPDATE totals SET evicted=19; UPDATE queue_config SET capacity=12000;`); err != nil {
		t.Fatal(err)
	}
	if err = old.Close(); err != nil {
		t.Fatal(err)
	}
	db, reader, err := openSpool(path)
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{db: db, reader: reader, run: "burst", queue: make(chan Event, 16384), stop: func() {}}
	c.startWriter()
	defer c.Close()
	done := make(chan bool, 2)
	for _, kind := range []string{"rule", "new"} {
		go func() {
			for range 5000 {
				c.enqueue(Event{Kind: kind})
			}
			done <- true
		}()
	}
	<-done
	<-done
	s := waitFlush(t, c)
	if s.Evicted != 19 || s.Capacity != 12000 || s.Queued != 10001 || s.Lost != 0 || s.Error != "" || s.NFLOGReceived != 5000 || s.ConntrackReceived != 5000 {
		t.Fatal(s)
	}
	for i := 0; i <= 10000; {
		b, err := c.Peek(t.Context())
		if err != nil || len(b.Events) == 0 {
			t.Fatal(i, err)
		}
		for _, e := range b.Events {
			want := fmt.Sprintf("burst-%d", i)
			if i == 0 {
				want = "old-1"
			}
			if e.EventID != want {
				t.Fatal(want, e.EventID)
			}
			i++
		}
		if err = c.Ack(t.Context(), b.Cursor); err != nil {
			t.Fatal(err)
		}
	}
}

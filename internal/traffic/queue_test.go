package traffic

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUpgradeQueueLimits(t *testing.T) {
	for _, old := range []int{50000, 120000} {
		path := filepath.Join(t.TempDir(), "spool.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`CREATE TABLE queue_config(id INTEGER PRIMARY KEY, capacity INTEGER NOT NULL CHECK(capacity BETWEEN 10000 AND 200000));
 CREATE TABLE spool(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,body BLOB NOT NULL);
 INSERT INTO spool VALUES(50000001,123,'{}');
 CREATE TABLE totals(id INTEGER PRIMARY KEY,evicted INTEGER NOT NULL);
 INSERT INTO totals VALUES(1,99);
 INSERT INTO queue_config VALUES(1,?)`, old); err != nil {
			t.Fatal(err)
		}
		db.Close()
		want := old
		if old == 50000 {
			want = 2000000
		}
		for _, next := range []int{10000000, 50000, 12345} {
			db, reader, err := openSpool(path)
			if err != nil {
				t.Fatal(err)
			}
			c := &Collector{db: db, reader: reader}
			s, err := c.Status(t.Context())
			if err != nil || s.Capacity != want || s.Queued != 1 || s.Evicted != 99 || s.Oldest != 123 || s.DiskMiB != 2048 {
				t.Fatal(s, err)
			}
			if err = c.SetQueueLimit(t.Context(), next); err != nil {
				t.Fatal(err)
			}
			want = next
			reader.Close()
			db.Close()
		}
	}
}

func TestQueueDiskPressure(t *testing.T) {
	c, _ := testSpool(t)
	ctx := t.Context()
	for _, m := range []int{63, 32769} {
		if err := c.SetQueueConfig(ctx, QueueConfig{Limit: 10000, DiskMiB: m}); err != ErrQueueLimit {
			t.Fatal(err)
		}
	}
	if err := c.SetQueueConfig(ctx, QueueConfig{Limit: 10000000, DiskMiB: 64}); err != nil {
		t.Fatal(err)
	}
	// Fill the spool with a few large rows to exercise real page allocation.
	if _, err := c.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<63)
 INSERT INTO spool(at,body) SELECT i,zeroblob(1048576) FROM n`); err != nil {
		t.Fatal(err)
	}
	b := []Event{{At: 64, EventID: "overflow", Rule: strings.Repeat("x", 1<<20)}}
	if err := c.appendBatch(ctx, b, true); !errors.Is(err, errAwaitExport) {
		t.Fatal(err)
	}
	if s, err := c.Status(ctx); err != nil || s.Oldest != 1 || s.Evicted != 0 || s.Queued != 63 {
		t.Fatal(s, err)
	}
	for range 2 {
		if err := c.appendBatch(ctx, b, false); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Status(ctx)
	if err != nil || s.DiskAllocatedBytes > 64<<20 || s.DiskMiB != 64 || s.Evicted == 0 || uint64(s.Queued)+s.Evicted != 64 || s.Oldest != int64(s.Evicted)+1 {
		t.Fatal(s, err)
	}
	if err = c.Ack(ctx, 64); err != nil {
		t.Fatal(err)
	}
	if s, err = c.Status(ctx); err != nil || s.Queued != 0 || s.DiskUsedBytes >= s.DiskAllocatedBytes || s.AckRate <= 0 {
		t.Fatal(s, err)
	}
}

func TestQueueForecast(t *testing.T) {
	start := time.Now()
	r := queueRates{started: start}
	r.add(start, 1200, 200, 720000)
	s := Status{Queued: 1000, Capacity: 2000, DiskMiB: 64, DiskUsedBytes: 1 << 20}
	r.report(start.Add(10*time.Second), &s)
	if s.WriteRate != 120 || s.AckRate != 20 || s.FillSeconds == nil || *s.FillSeconds != 10 || s.FillLimit != "events" {
		t.Fatal(s)
	}
	s.DiskUsedBytes = 50 << 20
	r.report(start.Add(10*time.Second), &s)
	if s.FillLimit != "disk" || *s.FillSeconds != 3 {
		t.Fatal(s)
	}
	r.add(start.Add(11*time.Second), 0, 1000, 0)
	r.report(start.Add(12*time.Second), &s)
	if s.FillSeconds != nil {
		t.Fatal(s)
	}
	r.report(start.Add(60*time.Second), &s)
	if s.WriteRate != 0 || s.AckRate != 0 {
		t.Fatal(s)
	}
}

func TestSparseSpoolRoundTrip(t *testing.T) {
	c, _ := testSpool(t)
	zero, packets := uint64(0), uint64(123)
	events := []Event{
		{At: 1, Kind: "rule", Action: "drop", EventID: "1", Source: "192.0.2.1", Destination: "198.51.100.1", Protocol: 6, SourcePort: 1025, DestinationPort: 443, Bytes: &zero, Packets: &packets, Rule: "example", Direction: "input", In: 3},
		{At: 2, Kind: "destroy", EventID: "2", NAT: true, ReplySource: "192.0.2.10", ReplyDestination: "198.51.100.2", ReplySourcePort: 80, ReplyDestinationPort: 442, ReplyBytes: &zero, ReplyPackets: &packets, Zone: 3, Out: 2},
	}
	if err := c.appendBatch(t.Context(), events, true); err != nil {
		t.Fatal(err)
	}
	b, err := c.Peek(t.Context())
	if err != nil || !reflect.DeepEqual(b.Events, events) {
		t.Fatal(b, err)
	}
}

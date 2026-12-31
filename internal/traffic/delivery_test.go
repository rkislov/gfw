package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReceiptThreadBudget(t *testing.T) {
	for mode, threads := range map[string]string{Balanced: "2", Latency: "2", Economy: "1"} {
		t.Run(mode, func(t *testing.T) {
			b := Bulk{Mode: mode, Count: 1, Protected: true, Body: appendRow(nil, &Event{At: 1, EventID: "a", Kind: "packet", Direction: "reply"})}
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if q.Get("max_threads") != threads {
					t.Errorf("unexpected thread budget %q", q.Get("max_threads"))
				}
				if q.Get("wanted_format") != "" {
					w.Write(make([]byte, 9)) // count=0 and empty array
				} else {
					w.Write(b.Body)
				}
			}))
			defer sink.Close()
			c := Connect(Destination{URL: sink.URL})
			defer c.Close()
			if missing, err := c.missingRows(t.Context(), b); err != nil || missing.Count != 1 {
				t.Fatal(err, missing.Count)
			}
			if ok, err := c.rangeReceipt(t.Context(), span{run: "test", AuditWindow: AuditWindow{MinMS: 1, MaxMS: 1, First: 1, Last: 1}}, b, []int{0, len(b.Body)}); err != nil || !ok {
				t.Fatal(err, ok)
			}
		})
	}
}

func TestDeliveryProfiles(t *testing.T) {
	// Empty modes in replies from older agents must behave as balanced.
	for _, tc := range []struct {
		mode  string
		count int
		ms    int
	}{
		{"", 1, 150}, {Balanced, 1, 150}, {Balanced, 1024, 40}, {Balanced, 4096, 10},
		{Economy, 1, 400}, {Economy, 4096, 100}, {Economy, 8191, 50},
		{Latency, 1, 40}, {Latency, 512, 20}, {Latency, 1024, 10},
	} {
		b := Bulk{Mode: tc.mode, Count: tc.count}
		if got, want := b.DeliveryDelay(), time.Duration(tc.ms)*time.Millisecond; got != want {
			t.Errorf("%q, %d rows: delay %v, want %v", tc.mode, tc.count, got, want)
		}
		b.Remaining = 1
		if b.DeliveryDelay() != 0 {
			t.Errorf("backlog delayed in %q", tc.mode)
		}
		b.Remaining, b.Count = 0, 8192
		if b.DeliveryDelay() != 0 {
			t.Errorf("full batch delayed in %q", tc.mode)
		}
	}
}

func TestDeliveryModeCompatibility(t *testing.T) {
	c, _ := testSpool(t)
	ctx := t.Context()
	check := func(want string, limit, disk int) {
		t.Helper()
		s, err := c.Status(ctx)
		if err != nil || s.Capacity != limit || s.DiskMiB != disk || s.QueueMode != want {
			t.Fatalf("status: %d / %d / %q, %v", s.Capacity, s.DiskMiB, s.QueueMode, err)
		}
		b, err := c.ExportBulk(ctx)
		if err != nil || b.Count != 0 || b.Mode != want {
			t.Fatalf("idle mode=%q rows=%d err=%v", b.Mode, b.Count, err)
		}
	}
	check(Balanced, 2000000, 2048)
	for _, mode := range []string{Latency, Balanced, Economy} {
		if !ValidQueueMode(mode) {
			t.Fatal(mode)
		}
		if err := c.SetQueueConfig(ctx, QueueConfig{Mode: mode, Limit: 10000, DiskMiB: 64}); err != nil {
			t.Fatal(err)
		}
		check(mode, 10000, 64)
	}
	for _, bad := range []string{"ECONOMY", "latency ", "unknown", "balanced\x00"} {
		if ValidQueueMode(bad) || !errors.Is(c.SetQueueConfig(ctx, QueueConfig{Limit: 50000, DiskMiB: 256, Mode: bad}), ErrQueueLimit) {
			t.Errorf("accepted %q", bad)
		}
	}
	check(Economy, 10000, 64)
	// The original PUT included only the row limit. The second version also
	// included the disk limit. Neither may reset the administrator's profile.
	var old QueueConfig
	if err := json.Unmarshal([]byte(`{"limit":32000}`), &old); err != nil {
		t.Fatal(err)
	}
	if err := c.SetQueueConfig(ctx, old); err != nil {
		t.Fatal(err)
	}
	check(Economy, 32000, 64)
	if err := c.SetQueueConfig(ctx, QueueConfig{Limit: 50000, DiskMiB: 128}); err != nil {
		t.Fatal(err)
	}
	check(Economy, 50000, 128)
}

func TestDeliveryDrainEstimate(t *testing.T) {
	start := time.Unix(1000, 0)
	var r queueRates
	s := Status{Capacity: 10000, Queued: 101}
	r.add(start, 100, 150, 5000)
	r.report(start.Add(10*time.Second), &s)
	// 15 confirmed/s minus 10 new/s. 101/5 rounds up to 21 seconds.
	if s.DrainSeconds == nil || *s.DrainSeconds != 21 || s.FillSeconds != nil {
		t.Fatal(s)
	}
	data, err := json.Marshal(s)
	if err != nil || !strings.Contains(string(data), `"drain_seconds":21`) {
		t.Fatal(err, string(data))
	}
	s.Queued = 0
	r.report(start.Add(10*time.Second), &s)
	if s.DrainSeconds != nil {
		t.Fatal("empty queue retained ETA")
	}
	s.Queued = 101
	r.add(start, 50, 0, 500)
	r.report(start.Add(10*time.Second), &s)
	if s.DrainSeconds != nil || s.FillSeconds != nil {
		t.Fatal("ETA at zero net progress")
	}
	r.add(start, 10, 0, 500)
	r.report(start.Add(10*time.Second), &s)
	if s.DrainSeconds != nil || s.FillSeconds == nil {
		t.Fatal("growing queue")
	}
	r.report(start.Add(time.Minute), &s)
	if s.DrainSeconds != nil || s.FillSeconds != nil {
		t.Fatal("stale ETA")
	}
}

func TestEconomySharedLaneBudget(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	db, reader, err := openSpool(filepath.Join(dir, "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer reader.Close()
	parent := &Collector{db: db, reader: reader, owner: lock, walDir: dir, run: strings.Repeat("a", 32)}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	configure := func(mode string) {
		t.Helper()
		if err := parent.SetQueueConfig(ctx, QueueConfig{Limit: 10000, Mode: mode}); err != nil {
			t.Fatal(err)
		}
	}
	configure(Economy)
	lanes, err := parent.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	defer lanes.Close()
	writers := lanes.Writers()
	checkModes := func(want string) {
		t.Helper()
		for i, q := range writers {
			b, err := q.ExportBulk(ctx)
			if err != nil || b.Mode != want {
				t.Fatalf("lane %d exported %q, %v", i, b.Mode, err)
			}
			s, err := q.Status(ctx)
			if err != nil || s.QueueMode != want {
				t.Fatalf("lane %d status %q, %v", i, s.QueueMode, err)
			}
		}
	}
	checkModes(Economy)
	configure(Latency)
	checkModes(Latency)
	configure(Economy)
	configure("") // A legacy update must also preserve the live setting.
	checkModes(Economy)

	// Hold the receipt queries so that their slots are still occupied when
	// the other WALs are waiting on disk. INSERT alone must not
	// release a slot. No calls are made to an external server.
	var inserts atomic.Int32
	receipts := make(chan struct{}, len(writers))
	release := make(chan struct{})
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			inserts.Add(1)
			return
		}
		if r.URL.Query().Get("expected_format") != "RowBinary" || r.URL.Query().Get("max_threads") != "1" {
			t.Error("unexpected receipt query")
			w.WriteHeader(400)
			return
		}
		select {
		case receipts <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, `{"rows":1,"ids":1,"verified":1}`)
	}))
	defer sink.Close()
	var wg sync.WaitGroup
	defer func() { cancel(); close(release); wg.Wait() }()
	for i, q := range writers {
		if i < len(lanes.Queues) {
			err = q.CommitPackets(ctx, []Event{{At: 1000, Direction: "original"}})
		} else {
			err = q.appendBatch(ctx, []Event{{At: 1000, EventID: fmt.Sprintf("%s-v-%d", parent.run, i), Kind: "vpp", Action: "egress", Direction: "lan"}}, true)
		}
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			if err := q.DrainPackets(ctx, Destination{URL: sink.URL}); ctx.Err() == nil {
				t.Errorf("unexpected drain exit %v", err)
			}
		})
	}
	waitFor := func(queued, flight int) {
		t.Helper()
		for _, q := range writers {
			for {
				s, err := q.Status(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if s.Queued == queued && s.FlightRows == flight {
					break
				}
				select {
				case <-time.After(5 * time.Millisecond):
				case <-ctx.Done():
					t.Fatal("queue status", s.Queued, s.FlightRows)
				}
			}
		}
	}
	for done := 0; done < len(writers); done += 2 {
		for range 2 {
			select {
			case <-receipts:
			case <-ctx.Done():
				t.Fatal("expected two concurrent exports")
			}
		}
		if done == 0 {
			frozen := 0
			for _, q := range writers {
				st, err := q.Status(ctx)
				if err != nil || st.Queued != 1 {
					t.Fatal(st.Queued, err)
				}
				frozen += st.FlightRows
			}
			if frozen != 2 {
				t.Fatalf("materialised %d batches while waiting for first receipts", frozen)
			}
		}
		if n := int(inserts.Load()); n != done+2 {
			t.Fatalf("started %d inserts with %d receipts released", n, done)
		}
		for range 2 {
			select {
			case release <- struct{}{}:
			case <-ctx.Done():
				t.Fatal("receipt release blocked")
			}
		}
	}
	waitFor(0, 0)
}

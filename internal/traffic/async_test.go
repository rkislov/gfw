package traffic

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestAsyncVPPLargeBatchDelivery(t *testing.T) {
	t.Setenv("GFW_AUDIT_ASYNC", "1")
	t.Setenv("GFW_AUDIT_ASYNC_MIB", "32")
	c, _ := testSpool(t)
	ctx := t.Context()
	if err := c.SetQueueLimit(ctx, 10000); err != nil {
		t.Fatal(err)
	}
	c.SetAuditReady(true)
	defer c.async.cancel()
	// Ten readers each have a full ring window available at once.
	const window = ringSlots * ringRows
	rows := make([]Event, 10*window)
	for i := range rows {
		rows[i] = Event{At: int64(i + 1), Kind: "vpp", Action: "egress", worker: uint8(i/window + 1)}
	}
	if err := c.appendWAL(ctx, rows, true); !errors.Is(err, errAwaitExport) {
		t.Fatal("expected oversize WAL rejection", err)
	}
	if err := c.persistVPP(ctx, rows); err != nil {
		t.Fatal(err)
	}
	clear(rows)
	// The first two chunks must become exportable without an earlier ACK.
	for deadline := time.Now().Add(2 * time.Second); c.AsyncAuditStats().Failures == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if s := c.AsyncAuditStats(); s.Saved != 8*window || s.Queued != 2*window || s.Failures == 0 || s.Lost != 0 {
		t.Fatal("no progress at minimum WAL capacity", s)
	}
	seen := 0
	for _, want := range []int{8 * window, 2 * window} {
		batch, err := c.PeekBulk(ctx, 10000)
		if err != nil || batch.Count != want {
			t.Fatal("wrong durable prefix", batch.Count, err)
		}
		events, err := batch.Decode()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			seen++
			if e.At != int64(seen) || e.EventID != fmt.Sprintf("test-v-%d", seen) {
				t.Fatal("gap, duplicate or reordered row", seen, e)
			}
		}
		if err := c.Ack(ctx, batch.Cursor); err != nil {
			t.Fatal(err)
		}
		asyncDrain(t, c)
	}
	if s := c.AsyncAuditStats(); seen != len(rows) || s.VPPSaved != uint64(seen) || s.Accepted != s.VPPSaved || s.Lost != 0 || s.Bytes != 0 {
		t.Fatal(s)
	}
}

func TestAsyncVPPLargeBatchAdmissionAndCancel(t *testing.T) {
	// Deliberately non-aligned windows: cutting at exactly burstBatch would
	// separate a reader's first descriptors from its last.
	const window = 900
	rows := make([]Event, vppMaxReaders*window)
	for i := range rows {
		rows[i] = Event{At: int64(i + 1), Kind: "vpp", worker: uint8(i / window)}
	}
	b := newAsyncBudget()
	a := &asyncWriter{c: &Collector{workerWAL: true}, budget: b}
	b.stats.Limit = asyncSize(rows)
	// All rows would fit as one job, but the additional queue metadata
	// does not. Reject the entire input, including its first window.
	if err := a.enqueue(rows, 0); err != nil {
		t.Fatal(err)
	}
	total := uint64(len(rows))
	if s := b.stats; a.head != nil || a.waitingRows != 0 || s.Accepted != 0 || s.Queued != 0 || s.Bytes != 0 || s.Lost != total {
		t.Fatal("partial admission", s)
	}
	b.stats.Limit = 32 << 20
	if err := a.enqueue(rows, 0); err != nil {
		t.Fatal(err)
	}
	if s := b.stats; s.Accepted != total || s.Queued != total || a.waitingRows != len(rows) {
		t.Fatal(s)
	}
	seen := 0
	for {
		job, _ := a.take()
		if job == nil {
			break
		}
		n := len(job.rows)
		if n > burstBatch || n%window != 0 || job.rows[0].At != int64(seen+1) || job.rows[n-1].At != int64(seen+n) {
			t.Fatal("split window or incorrect order", seen, n)
		}
		if seen == 0 {
			a.complete(job, nil)
		} else {
			a.complete(job, context.Canceled)
		}
		seen += n
	}
	const saved = burstBatch / window * window
	if s := b.stats; seen != len(rows) || s.VPPSaved != saved || s.Saved != saved || s.Lost != 2*total-saved ||
		a.c.lost.Load() != s.Lost || s.Bytes != 0 || s.Queued != 0 || a.waitingRows != 0 || !errors.Is(a.err, context.Canceled) {
		t.Fatal("bad partial commit accounting", s, a.err)
	}
	// Worker IDs can repeat across sockets. Still impose a hard bound.
	for i := range rows {
		rows[i].worker = 0
	}
	for _, part := range splitVPPWindows(rows) {
		if len(part.rows) == 0 || len(part.rows) > burstBatch {
			t.Fatal("unbounded transaction")
		}
	}
}

func TestAsyncVPPGroupWake(t *testing.T) {
	for _, mode := range []string{"block", "shutdown", "pressure", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			b := newAsyncBudget()
			a := &asyncWriter{c: &Collector{}, budget: b, wake: make(chan struct{}, 1)}
			rows := make([]Event, normalBatch)
			for i := range rows {
				rows[i] = Event{Kind: "vpp", At: int64(i + 1)}
			}
			if mode == "pressure" {
				b.stats.Limit = asyncSize(rows[:1])
			}
			if err := a.enqueue(rows[:1], 0); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			until := time.Now().Add(time.Minute)
			if mode == "deadline" {
				until = time.Now().Add(2 * time.Millisecond)
			}
			done := make(chan struct{})
			go func() { a.groupVPP(ctx, until); close(done) }()
			want := 1
			switch mode {
			case "block":
				want = normalBatch
				if err := a.enqueue(rows[1:], 0); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				a.mu.Lock()
				a.stopping = true
				a.mu.Unlock()
				a.signal()
			}
			select {
			case <-done:
				if mode == "deadline" && time.Now().Before(until) {
					t.Fatal("stale signal ended coalescing")
				}
			case <-time.After(time.Second):
				t.Fatal("missed VPP wakeup")
			}
			job, _ := a.take()
			if job == nil || len(job.rows) != want || a.waitingRows != 0 || job.rows[want-1].At != int64(want) {
				t.Fatal("wrong VPP window")
			}
			a.complete(job, nil)
		})
	}
}

func TestAsyncVPPMergedOwnership(t *testing.T) {
	b := newAsyncBudget()
	a := &asyncWriter{c: &Collector{workerWAL: true}, budget: b}
	other := &asyncWriter{c: &Collector{}, budget: b}
	var reused *Event
	for pass := range 3 {
		rows := make([]Event, 256)
		for i := range rows {
			rows[i] = Event{Kind: "vpp", worker: 1, Rule: "allow", Bytes: new(uint64), Packets: new(uint64),
				ReplyBytes: new(uint64), ReplyPackets: new(uint64), L7Ordinal: new(uint8)}
		}
		for frame := range 2 {
			for i := range rows {
				v := uint64(pass*512 + frame*256 + i)
				e := &rows[i]
				*e.Bytes, *e.Packets, *e.ReplyBytes, *e.ReplyPackets, *e.L7Ordinal = v, v+1, v+2, v+3, uint8(v)
			}
			if err := a.enqueue(rows, 0); err != nil {
				t.Fatal(err)
			}
		}
		// Different worker, must remain queued as a separate WAL entry.
		for i := range rows {
			rows[i].worker = 2
		}
		if err := a.enqueue(rows, 0); err != nil {
			t.Fatal(err)
		}
		job, _ := a.take()
		if job == nil || len(job.rows) != 512 || b.stats.Queued != 768 {
			t.Fatal("merge crossed worker boundary")
		}
		if pass > 0 && reused != &job.rows[0] {
			t.Fatal("merged allocation not reused")
		}
		reused = &job.rows[0]
		// Simulate a pending retry. Another WAL may already be filling the
		// original input storage while the merged batch remains in use.
		for i := range rows {
			*rows[i].Bytes = 99999
			rows[i].L7Ordinal = nil
		}
		for range 2 {
			if err := other.enqueue(rows, 0); err != nil {
				t.Fatal(err)
			}
		}
		for i, e := range job.rows {
			v := uint64(pass*512 + i)
			if e.worker != 1 || *e.Bytes != v || *e.Packets != v+1 || *e.ReplyBytes != v+2 || *e.ReplyPackets != v+3 || *e.L7Ordinal != uint8(v) {
				t.Fatalf("aliased merged row %d", i)
			}
		}
		foreign, _ := other.take()
		if foreign == nil || foreign.rows[0].L7Ordinal != nil || *foreign.rows[0].Bytes != 99999 {
			t.Fatal("stale borrowed counters")
		}
		other.complete(foreign, nil)
		separate, _ := a.take()
		if separate == nil || len(separate.rows) != 256 || separate.rows[0].worker != 2 {
			t.Fatal("worker boundary")
		}
		a.complete(separate, nil)
		a.complete(job, nil)
		for _, cached := range b.idle[:b.used] {
			if cached.next != nil {
				t.Fatal("retained FIFO references")
			}
			for _, row := range cached.rows {
				if row != (Event{}) {
					t.Fatal("retained event references")
				}
			}
		}
	}
	if s := b.stats; s.Saved != 3*5*256 || s.VPPSaved != s.Saved || s.Lost != 0 || s.Bytes != 0 {
		t.Fatal(s)
	}
}

func TestAsyncVPPCacheYieldsToOtherWAL(t *testing.T) {
	rows := make([]Event, 256)
	for i := range rows {
		rows[i].Kind = "vpp"
	}
	b := newAsyncBudget()
	b.stats.Limit = 2 * asyncSize(rows)
	a := &asyncWriter{c: &Collector{}, budget: b}
	other := &asyncWriter{c: &Collector{}, budget: b}
	for range 2 {
		if err := a.enqueue(rows, 0); err != nil {
			t.Fatal(err)
		}
	}
	job, _ := a.take()
	a.complete(job, nil)
	if b.idleBytes == 0 || b.idleBytes > b.stats.Limit {
		t.Fatalf("bad idle charge %d", b.idleBytes)
	}
	for i := range rows {
		rows[i].Kind = "log"
	}
	for range 3 {
		if err := other.enqueue(rows, 0); err != nil {
			t.Fatal(err)
		}
		if b.idleBytes+b.stats.Bytes > b.stats.Limit {
			t.Fatal("budget exceeded")
		}
	}
	if s := b.stats; s.Queued != 512 || s.Lost != 256 || s.Bytes != s.Limit || b.used != 0 {
		t.Fatal(s)
	}
}

func TestAsyncVPPConcurrentReuse(t *testing.T) {
	b := newAsyncBudget()
	var wg sync.WaitGroup
	for id := range 4 {
		wg.Go(func() {
			a := &asyncWriter{c: &Collector{}, budget: b}
			rows := make([]Event, 256)
			v := uint64(id)
			for i := range rows {
				rows[i] = Event{Kind: "vpp", Bytes: &v}
			}
			for range 20 {
				for range 2 {
					if err := a.enqueue(rows, 0); err != nil {
						t.Error(err)
						return
					}
				}
				job, _ := a.take()
				for _, e := range job.rows {
					if *e.Bytes != v {
						t.Error("cross-writer alias")
						return
					}
				}
				a.complete(job, nil)
			}
		})
	}
	wg.Wait()
	if s := b.stats; s.Accepted != 4*20*512 || s.Saved != s.Accepted || s.Bytes != 0 || s.Queued != 0 {
		t.Fatal(s)
	}
}

// Measure admission and coalescing separately from WAL encoding and fsync.
func BenchmarkAsyncVPP(b *testing.B) {
	frame, err := decodeVPP(sampleFrame(256), 10)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{256, 1024} {
		rows := make([]Event, 0, n)
		for len(rows) < n {
			rows = append(rows, frame...)
		}
		for _, batches := range []int{1, 4} {
			b.Run(fmt.Sprintf("%dx%d", batches, n), func(b *testing.B) {
				a := &asyncWriter{c: &Collector{}, budget: newAsyncBudget()}
				b.ReportAllocs()
				for b.Loop() {
					for range batches {
						if err := a.enqueue(rows, 0); err != nil {
							b.Fatal(err)
						}
					}
					job, _ := a.take()
					if job == nil || len(job.rows) != n*batches || *job.rows[len(job.rows)-1].Bytes == 0 {
						b.Fatal("bad batch")
					}
					a.complete(job, nil)
				}
			})
		}
	}
}

func asyncDrain(t *testing.T, c *Collector) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.DrainAsync(ctx); err != nil {
		t.Fatalf("drain %v: %+v", err, c.AsyncAuditStats())
	}
}

func TestAsyncWriterDelayAndOwnership(t *testing.T) {
	t.Setenv("GFW_AUDIT_ASYNC", "1")
	c, _ := testSpool(t)
	ctx := t.Context()
	c.SetAuditReady(true)
	// Occupy the single SQLite writer. Both receivers must return before
	// publication and immediately be able to overwrite all their scratch.
	conn, err := c.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	n, p, r, rp, o := uint64(300), uint64(1), uint64(400), uint64(2), uint8(7)
	rows := []Event{{At: 1000, Bytes: &n, Packets: &p, ReplyBytes: &r, ReplyPackets: &rp, Direction: "original", L7Ordinal: &o}}
	done := make(chan error, 1)
	go func() {
		if err := c.CommitPackets(ctx, rows); err != nil {
			done <- err
			return
		}
		rows[0].Kind = "vpp"
		rows[0].Action = "egress"
		done <- c.persistVPP(ctx, rows)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("receiver waited for WAL")
	}
	n, p, r, rp, o = 0, 0, 0, 0, 0
	rows[0] = Event{}
	if s := c.AsyncAuditStats(); s.Queued != 2 || s.Saved != 0 || s.Lost != 0 || s.Bytes == 0 || c.PacketAuditStats().Committed != 0 {
		t.Fatalf("premature durable publication %+v", s)
	}
	deadline, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if !errors.Is(c.DrainAsync(deadline), context.DeadlineExceeded) {
		t.Fatal("drain succeeded with blocked WAL")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	asyncDrain(t, c)
	s, err := c.Status(ctx)
	if err != nil || s.Async.Saved != 2 || s.Async.Bytes != 0 || s.Async.ForwardSaved != 1 || s.Async.VPPSaved != 1 || s.Audit.Original != 1 || s.Audit.Committed != 1 {
		t.Fatal(s.Async, s.Audit, err)
	}
	b, err := c.Peek(ctx)
	if err != nil || len(b.Events) != 2 || b.Events[0].Kind != "packet" || b.Events[1].Kind != "vpp" {
		t.Fatal(b, err)
	}
	for _, e := range b.Events {
		if *e.Bytes != 300 || *e.Packets != 1 || *e.ReplyBytes != 400 || *e.ReplyPackets != 2 {
			t.Fatal("scratch reused", e)
		}
	}
}

func TestAsyncWriterDiskFailureRetryFIFO(t *testing.T) {
	t.Setenv("GFW_AUDIT_ASYNC", "1")
	c, _ := testSpool(t)
	ctx := t.Context()
	c.SetAuditReady(true)
	if _, err := c.db.Exec("CREATE TRIGGER broken_disk BEFORE INSERT ON spool BEGIN SELECT RAISE(FAIL,'disk full'); END;"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitPackets(ctx, []Event{{At: 100, Direction: "reply"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.persistVPP(ctx, []Event{{At: 100, Kind: "vpp", Action: "egress"}}); err != nil {
		t.Fatal(err)
	}
	c.enqueue(Event{At: 100, Kind: "rule", Action: "pass"})
	deadline := time.Now().Add(2 * time.Second)
	for (c.AsyncAuditStats().Failures < 2 || c.AsyncAuditStats().Queued != 3) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s := c.AsyncAuditStats()
	if _, err := c.db.Exec("DROP TRIGGER broken_disk"); err != nil {
		t.Fatal(err)
	}
	if s.Saved != 0 || s.Queued != 3 || s.Failures < 2 || s.Lost != 0 || s.Peak != 3 {
		t.Fatal(s)
	}
	asyncDrain(t, c)
	if s := c.AsyncAuditStats(); s.Queued != 0 || s.Saved != 3 || s.OtherSaved != 1 || s.VPPSaved != 1 || s.ForwardSaved != 1 || s.Lost != 0 || c.PacketAuditStats().Reply != 1 {
		t.Fatal(s)
	}
	b, err := c.Peek(ctx)
	if err != nil || len(b.Events) != 3 || b.Events[0].EventID != "test-p-1" || b.Events[1].EventID != "test-v-1" || b.Events[2].EventID != "test-1" {
		t.Fatal("FIFO", b, err)
	}
}

func TestAsyncWriterSharedLimitAndRecovery(t *testing.T) {
	t.Setenv("GFW_AUDIT_ASYNC_MIB", "1")
	c := journalParent(t)
	c.startAsync(newAsyncBudget())
	defer stopAsyncWriters(c)
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	q := set.Queues[0]
	ctx := t.Context()
	held, err := q.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := q.CommitPackets(ctx, journalPackets(900)); err != nil {
		t.Fatal(err)
	}
	if err := set.Queues[1].CommitPackets(ctx, journalPackets(900)); err != nil {
		t.Fatalf("logging affected verdict: %v", err)
	}
	s := c.AsyncAuditStats()
	if s.Queued != 900 || s.Lost != 900 || s.Accepted != 900 || s.Limit != 1<<20 || s.Bytes > s.Limit || s.Bytes != s.PeakBytes {
		t.Fatal(s)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	asyncDrain(t, c)
	if err := set.Queues[1].CommitPackets(ctx, journalPackets(3)); err != nil {
		t.Fatal(err)
	}
	asyncDrain(t, c)
	status, err := c.Status(ctx)
	if err != nil || status.Lost != 900 || status.Async.Saved != 903 || status.Audit.Committed != 903 || status.Queued != 903 || status.Audit.Rejected != 0 {
		t.Fatal(status.Async, status.Lost, status.Audit, err)
	}
}

func TestAsyncWriterStopDrains(t *testing.T) {
	c := journalParent(t)
	c.startAsync(newAsyncBudget())
	if err := c.CommitPackets(t.Context(), journalPackets(80)); err != nil {
		t.Fatal(err)
	}
	if err := stopAsyncWriters(c); err != nil {
		t.Fatal(err)
	}
	if s := c.AsyncAuditStats(); s.Queued != 0 || s.Saved != 80 || s.Lost != 0 {
		t.Fatal(s)
	}
}

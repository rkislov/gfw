package traffic

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func journalParent(t testing.TB) *Collector {
	t.Helper()
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	db, reader, err := openSpool(filepath.Join(dir, "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close(); db.Close() })
	return &Collector{db: db, reader: reader, owner: lock, walDir: dir, run: strings.Repeat("a", 32)}
}

func journalPackets(n int) []Event {
	batch := make([]Event, n)
	for i := range batch {
		batch[i] = Event{At: 1000, Direction: "original"}
	}
	return batch
}

func TestJournalSharedCapacity(t *testing.T) {
	ctx := t.Context()
	c := journalParent(t)
	if err := c.CheckSingleWAL(); err != nil {
		t.Fatal(err)
	}
	if w := c.JournalWriters(); len(w) != 1 || w[0] != c {
		t.Fatal("single WAL")
	}
	if err := c.SetQueueConfig(ctx, QueueConfig{Limit: 10000, DiskMiB: 64, Mode: Economy}); err != nil {
		t.Fatal(err)
	}
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	w := c.JournalWriters()
	if len(w) != 4 || w[0] != c || w[1] != set.Queues[0] || w[2] != set.Queues[1] || w[3] != set.egress || w[3] == nil {
		t.Fatal("writer order")
	}
	var wg sync.WaitGroup
	var result [2]error
	for i, q := range set.Queues {
		wg.Go(func() {
			result[i] = q.CommitPackets(ctx, journalPackets(6000))
		})
	}
	wg.Wait()
	winner := 0
	if result[1] == nil {
		winner = 1
	}
	if result[winner] != nil || !errors.Is(result[1-winner], errAwaitExport) {
		t.Fatalf("shared limit across concurrent WALs: %v", result)
	}
	q := set.Queues[winner]
	if err = c.appendBatch(ctx, []Event{{At: 2000, Kind: "nflog", EventID: "parent"}}, false); err != nil {
		t.Fatal(err)
	}
	if err = c.appendBatch(ctx, journalPackets(4000), false); !errors.Is(err, errAwaitExport) {
		t.Fatal("eviction at shared limit", err)
	}
	b, err := q.ExportBulk(ctx)
	if err != nil || b.Count != 6000 || !b.Protected || b.Mode != Economy {
		t.Fatal(b.Count, b.Mode, err)
	}
	s, err := c.Status(ctx)
	if err != nil || s.Queued != 6001 || s.FlightRows != 6000 || s.Capacity != 10000 || s.Oldest != 1000 || s.Evicted != 0 || s.WriteRate <= 0 || s.Audit.Original != 6000 || len(s.Journals) != 3 {
		t.Fatal(s.Queued, s.FlightRows, s.Capacity, s.Oldest, err)
	}
	var allocated, used int64
	for i, writer := range w {
		var n, u int64
		if err := writer.reader.QueryRow("SELECT page_size*page_count+"+fileBytes+",page_size*(page_count-freelist_count)+"+fileBytes+" FROM pragma_page_size,pragma_page_count,pragma_freelist_count").Scan(&n, &u); err != nil {
			t.Fatal(err)
		}
		allocated += n
		used += u
		if i != 0 {
			m := s.Journals[i-1]
			if m.Writer != i || m.Run != writer.run || m.AuditWindow != writer.audit.ledger.snapshot() || writer == q && m.Queued != 6000 {
				t.Fatal("missing journal identity", i)
			}
		}
	}
	if allocated != s.DiskAllocatedBytes || used != s.DiskUsedBytes {
		t.Fatal("combined disk", allocated, used, s.DiskAllocatedBytes, s.DiskUsedBytes)
	}
	if err = c.SetQueueConfig(ctx, QueueConfig{Limit: 12000, DiskMiB: 128, Mode: Latency}); err != nil {
		t.Fatal(err)
	}
	if err = set.Queues[1-winner].CommitPackets(ctx, journalPackets(5000)); err != nil {
		t.Fatal(err)
	}
	if err = c.SetQueueConfig(ctx, QueueConfig{Limit: 10000, DiskMiB: 64, Mode: Balanced}); !errors.Is(err, ErrQueueLimit) {
		t.Fatal("reduced below pending rows", err)
	}
	for i, writer := range w {
		s, err = writer.Status(ctx)
		if err != nil || s.Capacity != 12000 || s.DiskMiB != 128 || s.QueueMode != Latency {
			t.Fatal("partial settings update", i, s.Capacity, s.DiskMiB, s.QueueMode, err)
		}
	}
	if err = q.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	if err = c.SetQueueLimit(ctx, 10000); err != nil {
		t.Fatal(err)
	}
	s, err = c.Status(ctx)
	if err != nil || s.Queued != 5001 || s.FlightRows != 0 || s.AckRate <= 0 || s.QueueMode != Latency || s.DiskMiB != 128 || c.confirmed.Load() != 6000 {
		t.Fatal(s.Queued, s.FlightRows, s.AckRate, s.QueueMode, s.DiskMiB, err)
	}
}

func TestJournalRestoreAndDownsize(t *testing.T) {
	ctx := t.Context()
	c := journalParent(t)
	set, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.SetQueueConfig(ctx, QueueConfig{Limit: 12000, DiskMiB: 128, Mode: Economy}); err != nil {
		t.Fatal(err)
	}
	q := set.Queues[3]
	if err = q.CommitPackets(ctx, []Event{{At: 123, Direction: "reply"}}); err != nil {
		t.Fatal(err)
	}
	b, err := q.ExportBulk(ctx)
	if err != nil || b.Count != 1 {
		t.Fatal(err)
	}
	if err = set.Close(); err != nil {
		t.Fatal(err)
	}
	if err = c.CheckSingleWAL(); err == nil {
		t.Fatal("single mode lost a protected flight")
	}
	if set, err = c.OpenPacketLanes(2); err == nil {
		set.Close()
		t.Fatal("downsizing lost a protected flight")
	}
	c.run = strings.Repeat("b", 32)
	set, err = c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	q = set.Queues[3]
	r, err := q.ExportBulk(ctx)
	if err != nil || !r.Replay || r.Cursor != b.Cursor || !bytes.Equal(r.Body, b.Body) || r.Mode != Economy {
		t.Fatal("flight changed", err)
	}
	if err = set.Queues[0].CommitPackets(ctx, journalPackets(12000)); !errors.Is(err, errAwaitExport) {
		t.Fatal("ignored pending packet in recovered quota", err)
	}
	if err = q.Ack(ctx, r.Cursor); err != nil {
		t.Fatal(err)
	}
	if err = set.Close(); err != nil {
		t.Fatal(err)
	}
	if err = c.CheckSingleWAL(); err != nil || c.inactiveDisk == 0 {
		t.Fatal("drained single WAL", err)
	}
	s, err := c.Status(ctx)
	if err != nil || len(s.Journals) != 0 || s.DiskAllocatedBytes <= c.inactiveDisk {
		t.Fatal(err, s.DiskAllocatedBytes, c.inactiveDisk)
	}
	set, err = c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	small, err := c.Status(ctx)
	if err != nil || small.DiskAllocatedBytes != s.DiskAllocatedBytes || small.Queued != 0 {
		t.Fatal("forgot allocations left by old writers", err, small.DiskAllocatedBytes, s.DiskAllocatedBytes)
	}
}

func TestJournalRecoversCombinedDiskPressure(t *testing.T) {
	ctx := t.Context()
	c := journalParent(t)
	if err := c.SetQueueConfig(ctx, QueueConfig{Limit: 10000, DiskMiB: 64, Mode: Economy}); err != nil {
		t.Fatal(err)
	}
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	// Model two previously independent spools. Their allocated extents
	// are sparse so the test doesn't have to write 66 MiB.
	for _, q := range set.Queues {
		if err = q.CommitPackets(ctx, journalPackets(1)); err != nil {
			t.Fatal(err)
		}
		const size = 33 << 20
		f, err := os.Create(segmentPath(q.walDir, 1))
		if err != nil {
			t.Fatal(err)
		}
		if err = errors.Join(f.Truncate(size), f.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err = q.db.Exec("INSERT INTO packet_files(tail,size) VALUES(1,?)", size); err != nil {
			t.Fatal(err)
		}
	}
	if err = set.Close(); err != nil {
		t.Fatal(err)
	}
	set, err = c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	if err = set.egress.appendBatch(ctx, []Event{{At: 1001, Kind: "vpp"}}, true); !errors.Is(err, errAwaitExport) {
		t.Fatal("allowed allocation while above global disk quota", err)
	}
	if err = c.SetQueueConfig(ctx, QueueConfig{Limit: 20000, DiskMiB: 64, Mode: Latency}); !errors.Is(err, ErrQueueLimit) {
		t.Fatal("accepted disk limit below allocated total", err)
	}
	s, err := c.Status(ctx)
	if err != nil || s.Queued != 2 || s.DiskAllocatedBytes < 66<<20 || s.Capacity != 10000 || s.QueueMode != Economy {
		t.Fatal(err, s.Queued, s.DiskAllocatedBytes, s.Capacity, s.QueueMode)
	}
	q := set.Queues[0]
	b, err := q.ExportBulk(ctx)
	if err != nil || b.Count != 1 {
		t.Fatal(err, b.Count)
	}
	if err = q.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	if err = q.CommitPackets(ctx, journalPackets(1)); err != nil {
		t.Fatal("failed to reclaim released quota", err)
	}
	s, err = c.Status(ctx)
	if err != nil || s.Queued != 2 || s.DiskAllocatedBytes > 64<<20 || s.Evicted != 0 {
		t.Fatal(err, s.Queued, s.DiskAllocatedBytes, s.Evicted)
	}
}

func TestJournalMissingSpool(t *testing.T) {
	c := journalParent(t)
	dir := journalDir(c.walDir, 1)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	payload := segmentPath(dir, 1)
	if err := os.WriteFile(payload, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckSingleWAL(); err == nil {
		t.Fatal("ignored missing index in single mode")
	}
	if set, err := c.OpenPacketLanes(2); err == nil {
		set.Close()
		t.Fatal("replaced missing index during startup")
	}
	if _, err := os.Stat(payload); err != nil {
		t.Fatal("deleted payload", err)
	}
}

func TestJournalDiskReserveAfterDrain(t *testing.T) {
	// Keep the real SQLite databases small by moving just the in-memory
	// pressure point down to the sum of four minimum shares plus 512 KiB.
	t.Setenv("GFW_PACKET_WAL", "")
	ctx := t.Context()
	c := journalParent(t)
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	set.budget.limit.bytes = 4*journalReserve + (512 << 10)
	large := func(size int) []Event {
		return []Event{{At: 1001, Direction: "original", Rule: strings.Repeat("x", size)}}
	}
	hot := set.Queues[0]
	if err = hot.CommitPackets(ctx, large(journalReserve)); err != nil {
		t.Fatal("hot journal cannot borrow spare capacity", err)
	}
	b, err := hot.ExportBulk(ctx)
	if err != nil || b.Count != 1 {
		t.Fatal(err, b.Count)
	}
	if err = hot.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	st, err := hot.Status(ctx)
	if err != nil || st.Queued != 0 || st.DiskAllocatedBytes <= journalReserve {
		t.Fatal("expected reusable pages in drained WAL", err, st.Queued, st.DiskAllocatedBytes)
	}
	if err = hot.CommitPackets(ctx, large(3<<20)); !errors.Is(err, errAwaitExport) {
		t.Fatal("hot journal consumed a peer's reserve", err)
	}
	if err = hot.CommitPackets(ctx, large(1<<20)); err != nil {
		t.Fatal("hot journal could not reuse SQLite pages", err)
	}
	if err = set.Queues[1].CommitPackets(ctx, large(1<<20)); err != nil {
		t.Fatal(err)
	}
	if err = c.appendBatch(ctx, large(1<<20), true); err != nil {
		t.Fatal(err)
	}
	if err = set.egress.appendBatch(ctx, large(1<<20), true); err != nil {
		t.Fatal(err)
	}
	st, err = c.Status(ctx)
	if err != nil || st.Queued != 4 || st.DiskAllocatedBytes > set.budget.limit.bytes || st.Evicted != 0 {
		t.Fatal("combined pressure", err, st.Queued, st.DiskAllocatedBytes, st.Evicted)
	}
}

package traffic

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSegmentedCrashRecovery(t *testing.T) {
	for _, mode := range []string{"segments", "workers"} {
		t.Run(mode, func(t *testing.T) { checkSegmentedRestart(t, mode) })
	}
}
func checkSegmentedRestart(t *testing.T, mode string) {
	dir := t.TempDir()
	open := func() *Collector {
		db, r, err := openSpool(filepath.Join(dir, "spool.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close(); r.Close() })
		c := &Collector{db: db, reader: r, run: strings.Repeat("a", 32)}
		if err = c.initFiles(dir); err != nil {
			t.Fatal(err)
		}
		return c
	}
	t.Setenv("GFW_PACKET_WAL", mode)
	c := open()
	ctx := t.Context()
	block := make([]Event, 1024)
	for i := range block {
		block[i] = Event{At: 1, Direction: "reply"}
	}
	if err := c.CommitPackets(ctx, block); err != nil {
		t.Fatal(err)
	}
	b, e := c.ExportBulk(ctx)
	if e != nil || b.Count != 1024 {
		t.Fatal(e, b.Count)
	}
	c.db.Close()
	c.reader.Close()
	orphan := segmentPath(dir, 2048)
	if err := os.WriteFile(orphan, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GFW_PACKET_WAL", "sqlite")
	c = open()
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	again, e := c.ExportBulk(ctx)
	if e != nil || !bytes.Equal(b.Body, again.Body) {
		t.Fatal(e)
	}
	if err := c.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(segmentPath(dir, 1024)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestDamagedSegmentCannotExport(t *testing.T) {
	c, path := testSpool(t)
	c.walDir = filepath.Dir(path)
	c.segmented = true
	if err := c.CommitPackets(t.Context(), make([]Event, 512)); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(segmentPath(c.walDir, 512), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExportBulk(t.Context()); err == nil {
		t.Fatal("truncated segment exported")
	}
	if err := c.initFiles(c.walDir); err == nil {
		t.Fatal("truncated segment accepted on restart")
	}
}

func TestSegmentPublicationRollback(t *testing.T) {
	c, path := testSpool(t)
	c.walDir = filepath.Dir(path)
	c.segmented = true
	ctx := t.Context()
	if _, err := c.db.Exec("CREATE TRIGGER reject_segment BEFORE INSERT ON spool BEGIN SELECT RAISE(ABORT,'quota'); END"); err != nil {
		t.Fatal(err)
	}
	batch := make([]Event, 512)
	for i := range batch {
		batch[i] = Event{At: 1, Direction: "original"}
	}
	if err := c.CommitPackets(ctx, batch); err == nil {
		t.Fatal("failed transaction acknowledged")
	}
	if _, err := os.Stat(segmentPath(c.walDir, 512)); !os.IsNotExist(err) {
		t.Fatal("orphaned file", err)
	}
	if _, err := c.db.Exec("DROP TRIGGER reject_segment"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitPackets(ctx, batch); err != nil {
		t.Fatal(err)
	}
	b, err := c.ExportBulk(ctx)
	if err != nil || b.Count != 512 || !b.Protected {
		t.Fatal(err, b.Count, b.Protected)
	}
}

func TestWorkerWALAtomic(t *testing.T) {
	t.Setenv("GFW_PACKET_WAL", "workers")
	c, path := testSpool(t)
	dir := filepath.Dir(path)
	if err := c.initFiles(dir); err != nil {
		t.Fatal(err)
	}
	c.SetAuditReady(true)
	ctx := t.Context()
	batch := []Event{{At: 1, Kind: "vpp", EventID: "v-1", worker: 1}, {At: 2, Kind: "vpp", EventID: "v-2", worker: 1}, {At: 3, Kind: "vpp", EventID: "v-3", worker: 2}}
	count := func(want int) {
		t.Helper()
		var allocated int64
		if err := c.db.QueryRow("SELECT " + fileBytes).Scan(&allocated); err != nil || allocated != 4096*int64(want) {
			t.Fatal(allocated, err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "packet-*.wal"))
		if err != nil || len(files) != want {
			t.Fatal(files, err)
		}
	}
	if _, err := c.db.Exec("CREATE TRIGGER broken BEFORE INSERT ON spool WHEN NEW.seq=3 BEGIN SELECT RAISE(FAIL,'io'); END"); err != nil {
		t.Fatal(err)
	}
	if err := c.tryAppend(ctx, batch, true, 0); err == nil {
		t.Fatal("partial commit")
	}
	count(0)
	if _, err := c.db.Exec("DROP TRIGGER broken"); err != nil {
		t.Fatal(err)
	}
	if err := c.appendBatch(ctx, batch, true); err != nil {
		t.Fatal(err)
	}
	count(2)
	status, err := c.Status(ctx)
	if err != nil || status.WorkerQueues[1].Rows != 2 || status.WorkerQueues[2].Bytes != 4096 {
		t.Fatal(status.WorkerQueues, err)
	}
	b, err := c.ExportBulk(ctx)
	if err != nil || !b.Protected || b.Count != 3 {
		t.Fatal(err, b.Count)
	}
	if err = c.initFiles(dir); err != nil {
		t.Fatal(err)
	}
	replay, err := c.ExportBulk(ctx)
	if err != nil || !replay.Replay || !bytes.Equal(b.Body, replay.Body) {
		t.Fatal(err)
	}
	for _, expected := range batch {
		e, next, err := readRow(b.Body)
		if err != nil || expected.EventID != e.EventID {
			t.Fatal(e, err)
		}
		b.Body = next
	}
	if err = c.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	count(0)
	if status, err = c.Status(ctx); err != nil || len(status.WorkerQueues) != 0 {
		t.Fatal(status.WorkerQueues, err)
	}
}

func TestAllocationMigration(t *testing.T) {
	c, _ := testSpool(t)
	if _, err := c.db.Exec("DROP TABLE packet_files; DROP TABLE packet_allocation; CREATE TABLE packet_files(tail INTEGER PRIMARY KEY,size INTEGER NOT NULL); INSERT INTO packet_files VALUES(1,1),(2,4096),(3,4097)"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.db.Exec(fileSchema); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := c.db.QueryRow("SELECT " + fileBytes).Scan(&n); err != nil || n != 16384 {
			t.Fatal(n, err)
		}
	}
	if _, err := c.db.Exec("DELETE FROM packet_files WHERE tail=3; UPDATE packet_files SET size=8193 WHERE tail=1"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := c.db.QueryRow("SELECT " + fileBytes).Scan(&n); err != nil || n != 16384 {
		t.Fatal(n, err)
	}
}

func TestReplayDigest(t *testing.T) {
	c, _ := testSpool(t)
	if err := c.CommitPackets(t.Context(), []Event{{At: 123, Direction: "reply"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExportBulk(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Exec("UPDATE export_digest SET digest=zeroblob(32)"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExportBulk(t.Context()); err == nil {
		t.Fatal("changed flight accepted")
	}
}
func TestKernelStamp(t *testing.T) {
	e := Event{Trace: strings.Repeat("a", 32), FlowID: "flow"}
	e.SetKernelStamp([]byte{0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 12})
	d := Event{FlowID: e.wireFlow()}
	d.unpackFlow()
	if d.FlowID != "flow" || d.Trace != e.Trace || d.KernelUS != 5000012 {
		t.Fatal(d)
	}
}

func TestSegmentedLargePacketBatches(t *testing.T) {
	c, path := testSpool(t)
	c.walDir, c.segmented = filepath.Dir(path), true
	ctx := t.Context()
	seq := 0
	for _, size := range []int{2049, 8192, 513} {
		rows := make([]Event, size)
		for i := range rows {
			seq++
			rows[i] = Event{At: int64(seq), Direction: []string{"reply", "original"}[seq%2], Trace: traceDigest([]byte("repeat")), Ticket: TicketBase + uint32(seq)}
		}
		if err := c.CommitPackets(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}
	b, err := c.ExportBulk(ctx)
	if err != nil || b.Count != seq || !b.Protected {
		t.Fatal(err, b.Count)
	}
	events, err := b.Decode()
	if err != nil || len(events) != seq {
		t.Fatal(err, len(events))
	}
	for i, e := range events {
		e.unpackFlow()
		if e.At != int64(i+1) || e.Direction != []string{"original", "reply"}[i%2] || e.Ticket != TicketBase+uint32(i+1) {
			t.Fatal(i, e)
		}
	}
	again, err := c.ExportBulk(ctx)
	if err != nil || !again.Replay || b.Cursor != again.Cursor || !bytes.Equal(b.Body, again.Body) {
		t.Fatal("unacknowledged blocks changed", err)
	}
	last := segmentPath(c.walDir, int64(seq))
	f, err := os.OpenFile(last, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(info.Size() - 1)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.ExportBulk(ctx); err == nil {
		t.Fatal("partial replay of damaged tail")
	}
}

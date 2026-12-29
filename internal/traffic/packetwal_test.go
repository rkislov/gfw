package traffic

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSegmentedCrashRecovery(t *testing.T) {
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
	t.Setenv("GFW_PACKET_WAL", "segments")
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

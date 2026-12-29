package traffic

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrozenExportCrashAndGrowth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool.db")
	open := func(run string) *Collector {
		db, r, e := openSpool(path)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { db.Close(); r.Close() })
		return &Collector{db: db, reader: r, run: strings.Repeat(run, 32)}
	}
	ctx := t.Context()
	a := open("a")
	ev := []Event{{At: 7, Direction: "reply"}, {At: 6, Direction: "original"}}
	if err := a.CommitPackets(ctx, ev); err != nil {
		t.Fatal(err)
	}
	b, e := a.ExportBulk(ctx)
	if e != nil || !b.Protected || b.Replay || b.Count != 2 {
		t.Fatal(b, e)
	}
	a.db.Close()
	a.reader.Close()
	a = open("b")
	if err := a.CommitPackets(ctx, ev); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int64{1, 3, 100} {
		if a.Ack(ctx, bad) == nil {
			t.Fatal("wrong cursor accepted", bad)
		}
	}
	again, err := a.ExportBulk(ctx)
	if err != nil || !again.Protected || !again.Replay || again.Count != 2 || again.Cursor != b.Cursor || !bytes.Equal(b.Body, again.Body) {
		t.Fatal(err, again)
	}
	if err = a.Ack(ctx, again.Cursor); err != nil {
		t.Fatal(err)
	}
	next, err := a.ExportBulk(ctx)
	if err != nil || next.Count != 2 || next.Cursor != 4 || bytes.Equal(next.Body, b.Body) {
		t.Fatal(next, err)
	}
	if err = a.Ack(ctx, next.Cursor); err != nil {
		t.Fatal(err)
	}
	old, err := a.AuditSegments(ctx, 2)
	if err != nil || len(old) != 1 || old[0].Window.ReplySum != 1 || old[0].Window.MinMS != 6 || old[0].Run != strings.Repeat("a", 32) {
		t.Fatal(old, err)
	}
}

func TestAuditGapAndRollback(t *testing.T) {
	a, _ := testSpool(t)
	a.run = strings.Repeat("d", 32)
	ev := []Event{{At: 3, Direction: "original"}, {At: 2, Direction: "reply"}}
	ctx := t.Context()
	for i := range 4 {
		op := ctx
		if i == 1 {
			var cancel context.CancelFunc
			op, cancel = context.WithCancel(ctx)
			cancel()
		}
		if e := a.CommitPackets(op, ev); (e != nil) != (i == 1) {
			t.Fatal(i, e)
		}
	}
	list, e := a.AuditSegments(ctx, 0)
	if e != nil || len(list) != 2 || list[0].Window.First != 5 || list[0].Window.Last != 8 || list[1].Window.Last != 2 || list[0].Window.ReplySum != 14 {
		t.Fatal(list, e)
	}
}

func TestStrictDecisionRetention(t *testing.T) {
	a, _ := testSpool(t)
	ctx := t.Context()
	if _, err := a.db.Exec("UPDATE queue_config SET capacity=10000"); err != nil {
		t.Fatal(err)
	}
	a.SetAuditReady(true)
	if err := a.appendBatch(ctx, []Event{{Kind: "rule"}, {Kind: "l7"}}, false); err != nil {
		t.Fatal(err)
	}
	a.SetAuditReady(false)
	if err := a.appendBatch(ctx, make([]Event, 10000), false); err != errAwaitExport {
		t.Fatal("strict decision evicted without ACK", err)
	}
	b, err := a.ExportBulk(ctx)
	if err != nil || b.Count != 2 || a.Ack(ctx, b.Cursor) != nil {
		t.Fatal(b.Count, err)
	}
	if err := a.appendBatch(ctx, make([]Event, 10000), false); err != nil {
		t.Fatal(err)
	}
}

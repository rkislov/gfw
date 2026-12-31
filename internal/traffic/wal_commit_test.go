package traffic

import (
	"fmt"
	"testing"
)

// Include the durability fence, range bookkeeping and queue limits.
func BenchmarkLaneCommit(b *testing.B) {
	for _, n := range []int{8, 128} {
		for _, prepared := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/prepared=%t", n, prepared), func(b *testing.B) {
				c := journalParent(b)
				lanes, err := c.OpenPacketLanes(2)
				if err != nil {
					b.Fatal(err)
				}
				defer lanes.Close()
				q := lanes.Queues[0]
				if !prepared {
					defer func(old walStatements) { q.statements = old }(q.statements)
					q.statements = nil
				}
				events := journalPackets(n)
				for i := 1; i < n; i += 2 {
					events[i].Direction = "reply"
				}
				pending := 0
				for b.Loop() {
					if err := q.CommitPackets(b.Context(), events); err != nil {
						b.Fatal(err)
					}
					pending += n
					if pending >= 65536 {
						// Keep long benchmark runs below the shared quota.
						b.StopTimer()
						for pending > 0 {
							block, err := q.ExportBulk(b.Context())
							if err != nil || block.Count == 0 {
								b.Fatal("export", block.Count, err)
							}
							if err := q.Ack(b.Context(), block.Cursor); err != nil {
								b.Fatal(err)
							}
							pending -= int(block.Count)
						}
						b.StartTimer()
					}
				}
			})
		}
	}
}

// A group spanning two RowBinary blocks must be invisible if committing
// the second block fails. Reusing the prepared insert must not reuse the
// failed transaction, the old payload or an acknowledged sequence number.
func TestJournalPreparedGroupRollback(t *testing.T) {
	ctx := t.Context()
	c := journalParent(t)
	lanes, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer lanes.Close()
	q := lanes.Queues[0]
	if _, err = q.db.Exec("CREATE TRIGGER reject_tail BEFORE INSERT ON spool WHEN NEW.seq=513 BEGIN SELECT RAISE(ABORT,'test failure'); END"); err != nil {
		t.Fatal(err)
	}
	events := journalPackets(513)
	events[512].Direction = "reply"
	if err = q.CommitPackets(ctx, events); err == nil {
		t.Fatal("failed tail committed")
	}
	if b, e := q.ExportBulk(ctx); e != nil || b.Count != 0 {
		t.Fatal("partially visible group", b.Count, e)
	}
	if segments, e := q.AuditSegments(ctx, 0); e != nil || len(segments) != 0 {
		t.Fatal("partial ledger", segments, e)
	}
	if _, err = q.db.Exec("DROP TRIGGER reject_tail"); err != nil {
		t.Fatal(err)
	}
	if err = q.CommitPackets(ctx, events); err != nil {
		t.Fatal(err)
	}
	if b, e := q.ExportBulk(ctx); e != nil || b.Count != 513 || !b.Protected {
		t.Fatal("missing protected group", b.Count, e)
	}
	segs, err := q.AuditSegments(ctx, 0)
	if err != nil || len(segs) != 1 {
		t.Fatal(segs, err)
	}
	w := segs[0].Window
	if w.First != 514 || w.Last != 1026 || w.Original != 512 || w.Reply != 1 || w.ReplySum != 1026 || w.Directions == "" {
		t.Fatal(w)
	}
}

func TestJournalPacketKernelTime(t *testing.T) {
	c := journalParent(t)
	events := []Event{
		{At: 10000, KernelUS: 5992999, Direction: "original"},
		{At: 10001, Direction: "reply"},
	}
	if err := c.CommitPackets(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(t.Context())
	if err != nil || st.AuditWindow.MinMS != 5992 || st.AuditWindow.MaxMS != 10001 {
		t.Fatal(st.AuditWindow, err)
	}
	segs, err := c.AuditSegments(t.Context(), 0)
	if err != nil || len(segs) != 1 || segs[0].Window.MinMS != 5992 || segs[0].Window.MaxMS != 10001 {
		t.Fatal(segs, err)
	}
	b, err := c.Peek(t.Context())
	if err != nil || len(b.Events) != 2 || b.Events[0].At != 5992 || b.Events[1].At != 10001 {
		t.Fatal(b, err)
	}
}

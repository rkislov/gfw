package traffic

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestJournalACKRejectsCrossLaneAndReplaysAfterRestart(t *testing.T) {
	ctx := t.Context()
	parent := journalParent(t)
	set, err := parent.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	var flights [2]Bulk
	for i, q := range set.Queues {
		if err := q.CommitPackets(ctx, journalPackets(4)); err != nil {
			t.Fatal(err)
		}
		flights[i], err = q.ExportBulk(ctx)
		if err != nil || !flights[i].Protected || flights[i].Replay {
			t.Fatal("expected protected first flight", err)
		}
	}
	if flights[0].Cursor != flights[1].Cursor {
		t.Fatal("test needs equal cursors")
	}
	digest := sha256.Sum256(flights[0].Body)
	if err := set.Queues[1].AckJournal(ctx, flights[0].Cursor, digest[:]); err == nil {
		t.Fatal("cross-lane ACK")
	}
	if err := set.Queues[0].AckJournal(ctx, flights[0].Cursor-1, digest[:]); err == nil {
		t.Fatal("short ACK")
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	parent.run = strings.Repeat("b", 32)
	set, err = parent.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	for i, q := range set.Queues {
		b, err := q.ExportBulk(ctx)
		if err != nil || !b.Protected || !b.Replay || !bytes.Equal(b.Body, flights[i].Body) {
			t.Fatal("changed flight", i, err)
		}
		digest := sha256.Sum256(b.Body)
		if err := q.AckJournal(ctx, b.Cursor, digest[:]); err != nil {
			t.Fatal(err)
		}
		if err := q.CommitPackets(ctx, journalPackets(3)); err != nil {
			t.Fatal(err)
		}
		if err := q.AckJournal(ctx, b.Cursor, digest[:]); err == nil {
			t.Fatal("accepted stale acknowledgement")
		}
		next, err := q.ExportBulk(ctx)
		if err != nil || next.Count != 3 || next.Replay {
			t.Fatal("stale ACK changed tail", i, err)
		}
	}
}

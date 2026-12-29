package bench

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

// The first process is killed by the harness, without a clean SQLite close.
func TestAuditRecovery(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_PATH") != "linux" {
		t.Skip("requires audit.sh")
	}
	if _, err := os.Stat("/run/netns/lan"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	c, err := traffic.Open("/tmp/spool-crash")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if os.Getenv("GFW_PHASE") == "fill" {
		if err = c.SetQueueLimit(ctx, 20000); err != nil {
			t.Fatal(err)
		}
		initial := make([]traffic.Event, 20000)
		for i := range initial {
			initial[i] = traffic.Event{At: time.Now().UnixMilli(), Direction: []string{"original", "reply"}[i%2], Rule: "fixture"}
		}
		if err = c.CommitPackets(ctx, initial); err != nil {
			t.Fatal(err)
		}
	} else {
		b, err := c.ExportBulk(ctx)
		if err != nil || b.Count != 20000 {
			t.Fatal(err, b.Count)
		}
		db := traffic.Connect(traffic.Destination{NativePort: os.Getenv("GFW_TEST_NATIVE_PORT"), URL: "http://127.0.0.1:8123", Database: "recovery", User: "default"})
		if err = db.Init(ctx); err != nil {
			t.Fatal(err)
		}
		// Commit a non-aligned prefix only. Replaying all original chunks with
		// their deduplication tokens would silently duplicate this prefix.
		defer db.Close()
		const prefix = 1234
		events, e := b.Decode()
		if e != nil {
			t.Fatal(e)
		}
		if err = db.Insert(ctx, traffic.Batch{Events: events[:prefix]}); err != nil {
			t.Fatal(err)
		}
		b, err = c.ExportBulk(ctx)
		if err != nil || !b.Replay {
			t.Fatal("missing replay marker", err)
		}
		if err = db.InsertParallel(ctx, b); err != nil {
			t.Fatal(err)
		}
		if r := db.LastReceipt(); r == nil || !r.Replay || r.Resent != 20000-prefix || r.Original != 10000 || r.Reply != 10000 {
			t.Fatalf("incomplete replay receipt %+v", r)
		}
		// Simulate a lost ACK and a fresh exporter without in-memory checkpoints.
		replay := traffic.Connect(traffic.Destination{NativePort: os.Getenv("GFW_TEST_NATIVE_PORT"), URL: "http://127.0.0.1:8123", Database: "recovery", User: "default"})
		defer replay.Close()
		retry, err := c.ExportBulk(ctx)
		if err != nil || retry.Cursor != b.Cursor || !bytes.Equal(retry.Body, b.Body) {
			t.Fatal("export boundary moved", err)
		}
		if err = replay.InsertParallel(ctx, retry); err != nil {
			t.Fatal(err)
		}
		if r := replay.LastReceipt(); r == nil || !r.Replay || r.Resent != 0 || r.Rows != 20000 {
			t.Fatalf("unexpected second delivery %+v", r)
		}
		segments, err := c.AuditSegments(ctx, 0)
		if err != nil || len(segments) != 1 {
			t.Fatal(segments, err)
		}
		check, err := db.CheckAudit(ctx, segments[0].Run, segments[0].Window)
		if err != nil || !check.Matched || check.Unique != 20000 || !check.DirectionsMatch || check.Original != 10000 || check.Reply != 10000 {
			t.Fatal(check, err)
		}
		if err = c.Ack(ctx, b.Cursor); err != nil {
			t.Fatal(err)
		}
	}
	stop, err := l7.StartAudit(c)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err = os.WriteFile("/tmp/"+os.Getenv("GFW_PHASE"), []byte("ready"), 0600); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		st, err := c.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if os.Getenv("GFW_PHASE") == "fill" {
			if st.Audit.Rejected == 1 && st.Queued == 20000 && st.Evicted == 0 {
				if err = os.WriteFile("/tmp/rejected", []byte("full"), 0600); err != nil {
					t.Fatal(err)
				}
				<-ctx.Done()
			}
		} else if st.Audit.Committed == 1 {
			t.Logf("replayed 20000 events, resumed transit: %+v", st.Audit)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(ctx.Err())
}

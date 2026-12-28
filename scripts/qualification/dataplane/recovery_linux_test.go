package bench

import (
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
			initial[i] = traffic.Event{At: time.Now().UnixMilli(), Direction: "original", Rule: "fixture"}
		}
		if err = c.CommitPackets(ctx, initial); err != nil {
			t.Fatal(err)
		}
	} else {
		b, err := c.PeekBulk(ctx, traffic.BulkSize)
		if err != nil || b.Count != 20000 {
			t.Fatal(err, b.Count)
		}
		db := traffic.Connect(traffic.Destination{URL: "http://127.0.0.1:8123", Database: "recovery", User: "default"})
		if err = db.Init(ctx); err != nil {
			t.Fatal(err)
		}
		if err = db.InsertParallel(ctx, b); err != nil {
			t.Fatal(err)
		}
		// Simulate a lost ACK and a fresh exporter without in-memory checkpoints.
		replay := traffic.Connect(traffic.Destination{URL: "http://127.0.0.1:8123", Database: "recovery", User: "default"})
		if err = replay.InsertParallel(ctx, b); err != nil {
			t.Fatal(err)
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

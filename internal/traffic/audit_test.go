package traffic

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestPacketProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool.db")
	open := func() *Collector {
		db, r, err := openSpool(path)
		if err != nil {
			t.Fatal(err)
		}
		return &Collector{db: db, reader: r, run: "audit"}
	}
	c := open()
	ctx := t.Context()
	if _, err := c.db.Exec("UPDATE queue_config SET capacity=10000"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitPackets(ctx, []Event{{Direction: "original"}, {Direction: "reply"}}); err != nil {
		t.Fatal(err)
	}
	c.db.Close()
	c.reader.Close()
	c = open()
	defer c.db.Close()
	defer c.reader.Close()
	if err := c.appendBatch(ctx, make([]Event, 9998), true); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitPackets(ctx, []Event{{}}); !errors.Is(err, errAwaitExport) {
		t.Fatal(err)
	}
	if err := c.appendBatch(ctx, []Event{{Kind: "rule"}}, false); !errors.Is(err, errAwaitExport) {
		t.Fatal(err)
	}
	b, err := c.Peek(ctx)
	if err != nil || len(b.Events) < 2 || b.Events[0].Kind != "packet" || b.Events[0].EventID == b.Events[1].EventID || b.Events[1].Direction != "reply" {
		t.Fatal("missing packet", err)
	}
	if err = c.Ack(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err = c.CommitPackets(ctx, []Event{{}}); err != nil {
		t.Fatal(err)
	}
}

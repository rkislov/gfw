package traffic

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestRowBinaryBounds(t *testing.T) {
	a, b, c := uint64(0), ^uint64(0), uint64(1<<63)
	e := Event{EventID: "x", At: 1234567890123, Device: "device", Boot: "boot", Namespace: "ns", Kind: "rule", FlowID: "flow", Zone: 2000, Source: "2001:db8::1", Destination: "2001:db8::2", SourcePort: 65535, DestinationPort: 443, ReplySource: "1", ReplyDestination: "2", ReplySourcePort: 80, ReplyDestinationPort: 9, Protocol: 6, NAT: true, Bytes: &a, Packets: &b, ReplyBytes: &c, Rule: strings.Repeat("r", 200), Revision: 42, Action: "accept", Direction: "forward", In: 300, Out: 70000}
	row := appendRow(nil, &e)
	for i := range row {
		if _, _, err := readRow(row[:i]); err == nil {
			t.Fatalf("accepted truncation at byte %d", i)
		}
	}
	got, tail, err := readRow(row)
	if err != nil || len(tail) != 0 || !reflect.DeepEqual(got, e) {
		t.Fatal(got, err)
	}
}

func TestBulkRestartAndPartialAck(t *testing.T) {
	ctx := t.Context()
	c, path := testSpool(t)
	if _, err := c.db.Exec(`INSERT INTO spool(at,body) VALUES(0,'{"event_id":"legacy"}')`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 35000; i += 500 {
		events := make([]Event, 500)
		for j := range events {
			events[j] = Event{EventID: fmt.Sprint(i + j + 1), At: int64(i + j + 1)}
		}
		if err := c.appendBatch(ctx, events, true); err != nil {
			t.Fatal(err)
		}
	}
	// A new connection can export a queue written before the panel restarted.
	db, reader, err := openSpool(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer reader.Close()
	restored := Collector{db: db, reader: reader}
	b, err := restored.PeekBulk(ctx, BulkSize)
	if err != nil || b.Count != 32501 || b.LastID != "32500" || b.Cursor != 32501 {
		t.Fatal(err, b.Count, b.Cursor, b.LastID)
	}
	if err = b.SkipThrough("1002"); err != nil {
		t.Fatal(err)
	}
	rows, err := b.Decode()
	if err != nil || len(rows) != 31498 || rows[0].EventID != "1003" {
		t.Fatal(err, len(rows))
	}
	if err = restored.Ack(ctx, 1003); err != nil {
		t.Fatal(err)
	}
	b, err = restored.PeekBulk(ctx, BulkSize)
	if err != nil || b.LastID != "33500" {
		t.Fatal(err, b.LastID)
	}
	if err = b.SkipThrough("32500"); err != nil || b.Count != 1000 {
		t.Fatal(err, b.Count)
	}
	if err = restored.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(ctx)
	if err != nil || st.Queued != 1500 || st.Oldest != 33501 {
		t.Fatal(st, err)
	}
	if _, err = db.Exec("UPDATE spool SET body=substr(body,1,length(body)-1) WHERE seq=(SELECT min(seq) FROM spool)"); err != nil {
		t.Fatal(err)
	}
	if _, err = restored.PeekBulk(ctx, BulkSize); err == nil {
		t.Fatal("corrupt block exported")
	}
}

func TestSessionLog(t *testing.T) {
	c, _ := testSpool(t)
	c.enqueue(Event{FlowID: "one", sessionStart: true, Rule: "web", Action: "accept", Direction: "forward", Kind: "rule", Revision: 6})
	c.enqueue(Event{FlowID: "one", Kind: "update"})
	c.enqueue(Event{FlowID: "two", Kind: "destroy"})
	c.enqueue(Event{FlowID: "one", Kind: "destroy"})
	c.enqueue(Event{FlowID: "one", Kind: "destroy"})
	waitFlush(t, c)
	b, err := c.Peek(t.Context())
	if err != nil || len(b.Events) != 5 {
		t.Fatal(b, err)
	}
	for i, e := range b.Events {
		if i == 3 {
			if e.Kind != "destroy" || e.Rule != "web" || e.Revision != 6 || e.Direction != "forward" || e.Action != "accept" {
				t.Fatal(e)
			}
		} else if i != 0 && e.Rule != "" {
			t.Fatal(e)
		}
	}
}

func TestSessionCloseBeforeNFLOG(t *testing.T) {
	c, _ := testSpool(t)
	c.nflogConntrack.Store(true)
	c.enqueue(Event{FlowID: "short", Kind: "destroy"})
	c.enqueue(Event{FlowID: "short", sessionStart: true, Rule: "web", Action: "accept", Direction: "forward", Kind: "rule", Revision: 6})
	waitFlush(t, c)
	b, err := c.Peek(t.Context())
	if err != nil || len(b.Events) != 2 || b.Events[1].Kind != "destroy" || b.Events[1].Rule != "web" {
		t.Fatal(b, err)
	}
}

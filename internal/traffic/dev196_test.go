package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestKernelSequenceAndRoundTrip(t *testing.T) {
	var c Collector
	for _, n := range []uint32{0xfffffffe, 0xffffffff, 0, 1, 3, 3} {
		e := Event{Kind: "packet", FlowID: "flow", Trace: strings.Repeat("a", 32), Ticket: TicketBase + 2, KernelUS: 111, QueueIDPlusOne: c.ObserveQueueID(n, n == 1)}
		v := Event{Kind: e.Kind, FlowID: e.wireFlow()}
		v.unpackFlow()
		if v != e {
			t.Fatalf("%+v vs %+v", v, e)
		}
	}
	c.AuditRebound()
	c.ObserveQueueID(25, false)
	a := c.PacketAuditStats()
	if a.QueueBreaks != 2 || a.QueueSeen != 7 || a.GSO != 1 || a.QueueLast != 26 {
		t.Fatal(a)
	}
	e := Event{Kind: "packet", QueueIDPlusOne: 1, FlowID: "42", Ticket: TicketBase + 3, KernelUS: 456}
	e = Event{Kind: e.Kind, FlowID: e.wireFlow()}
	e.unpackFlow()
	if e.FlowID != "42" || e.QueueIDPlusOne != 1 || e.Ticket != TicketBase+3 || e.KernelUS != 456 {
		t.Fatal(e)
	}
}
func TestAuditFreeSpace(t *testing.T) {
	b := []walBlock{{data: make([]byte, 4097)}, {data: []byte{1}}}
	if fitsAuditDisk((64<<20)+12287, b) || !fitsAuditDisk((64<<20)+12288, b) {
		t.Fatal("reserve or rounding")
	}
}
func TestByteBalancedProtectedParts(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	sizes := []int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		sizes = append(sizes, len(raw))
		for len(raw) > 0 {
			e, rest, err := readRow(raw)
			if err != nil {
				t.Error(err)
				return
			}
			got[e.EventID]++
			raw = rest
		}
	}))
	defer server.Close()
	c := Connect(Destination{URL: server.URL})
	defer c.Close()
	b := Bulk{Protected: true, Count: partRows + 1}
	offsets := []int{0}
	for i := range b.Count {
		extra := ""
		if i < 1000 {
			extra = strings.Repeat("x", 700)
		}
		b.Body = appendRow(b.Body, &Event{EventID: string(rune(1000 + i)), FlowID: extra})
		offsets = append(offsets, len(b.Body))
	}
	if err := c.insertIndexed(context.Background(), b, offsets); err != nil {
		t.Fatal(err)
	}
	if len(got) != b.Count || len(sizes) != 2 || max(sizes[0], sizes[1])-min(sizes[0], sizes[1]) > 2048 {
		t.Fatal(len(got), sizes)
	}
}

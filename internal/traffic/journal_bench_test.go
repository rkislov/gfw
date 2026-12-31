package traffic

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestVPPJournalMixedDecisions(t *testing.T) {
	frame := sampleFrame(4)
	frame[128+1], frame[128+5] = 1, 67
	frame[256+6] = 2
	frame[384+2], frame[384+112] = 6, 6
	events, err := decodeVPP(frame, 10)
	if err != nil || len(events) != 4 {
		t.Fatal(err, events)
	}
	if *events[1].Bytes != 67 || *events[0].Bytes != 48 || events[1].Direction != "lan" ||
		events[1].Trace == events[0].Trace || events[1].Action != "egress" || events[2].Action != "drop" ||
		events[3].Action != "egress" || events[3].Destination != "c633:6402::" {
		t.Fatal(events)
	}
	*events[1].Packets = 99
	if *events[0].Packets != 1 || *events[2].Packets != 1 {
		t.Fatal("shared packet counts")
	}
	frame[128+48+10] = '!'
	if _, err := decodeVPPInto(events, frame, 10); err == nil {
		t.Fatal("invalid second rule reused the previous decision")
	}
}

func TestAppendWireFlowFields(t *testing.T) {
	long := strings.Repeat("x", 256)
	for _, tt := range []struct {
		event Event
		want  string
	}{
		{Event{FlowID: long, Trace: "abc", KernelUS: 123, Ticket: TicketBase + 1, QueueIDPlusOne: 4294967296}, long + "||||||abc|123|2684354561|4294967296"},
		{Event{FlowID: "p", QueueIDPlusOne: 1}, "p|||||||0||1"},
		{Event{FlowID: "l|7|a|b|c|d", Trace: "abc"}, "l|7|a|b|c|d|abc"},
		{Event{FlowID: "l|7|a|b|c|d|e", Trace: "abc"}, "l|7|a|b|c|d|e"},
	} {
		if got := string(tt.event.appendWireFlow([]byte("row:"))); got != "row:"+tt.want {
			t.Errorf("wire value %q", got)
		}
	}
}

func sampleFrame(n int) []byte {
	buf := make([]byte, n*128)
	for i := range n {
		r := buf[i*128:]
		copy(r, vppFixture())
		r[0], r[6], r[7] = 3, 1, 1
		copy(r[48:], "allow-web")
		r[112], r[113] = 4, 17
		binary.BigEndian.PutUint32(r[114:], uint32(i))
	}
	return buf
}

func BenchmarkVPPJournal(b *testing.B) {
	frame := sampleFrame(256)
	events := make([]Event, 0, 256)
	buf := make([]byte, 0, 256*320)
	for b.Loop() {
		var err error
		events, err = decodeVPPInto(events, frame, 10)
		if err != nil {
			b.Fatal(err)
		}
		buf = buf[:0]
		for i := range events {
			buf = appendRow(buf, &events[i])
		}
	}
}

func BenchmarkPacketJournal(b *testing.B) {
	packet := Event{FlowID: "1234", Kind: "packet", Direction: "reply", Trace: "0123456789abcdef0123456789abcdef", KernelUS: 1234567890000, Ticket: TicketBase + 12, QueueIDPlusOne: 258739}
	buf := make([]byte, 0, 512)
	for b.Loop() {
		buf = appendRow(buf[:0], &packet)
	}
}

package traffic

import "testing"

func TestTicketRoundTrip(t *testing.T) {
	for _, mark := range []uint32{0, 0x47001234, 0x4c380000, 0x9fffffff, 0xa0000000, 0xafffffff, 0xb0000000} {
		in := Event{FlowID: "conn", Trace: traceDigest([]byte("repeat")), KernelUS: 123}
		in.SetTicket(mark)
		out := Event{FlowID: in.wireFlow()}
		out.unpackFlow()
		want := uint32(0)
		if mark >= 0xa0000000 && mark <= 0xafffffff {
			want = mark
		}
		if out.FlowID != in.FlowID || out.Trace != in.Trace || out.KernelUS != 123 || out.Ticket != want {
			t.Fatal(mark, out)
		}
	}
}

func TestRoutingHeaderTrace(t *testing.T) {
	for _, proto := range []byte{89, 112} {
		ip := make([]byte, 44)
		copy(ip, []byte{0x45, 0, 0, 44, 1, 2, 0, 0, 64, proto})
		copy(ip[20:], []byte{2, 1, 0, 24, 192, 0, 2, 1})
		tag := [16]byte{4, proto, 0, 44, 1, 2, 0, 0, 2, 1, 0, 24}
		if proto == 89 {
			copy(tag[10:], ip[24:28])
		}
		key := traceDigest(tag[:])
		if HeaderTrace(ip) != key || HeaderTrace(ip[:27]) != "" {
			t.Fatal(proto)
		}
		ip[36]++
		if HeaderTrace(ip) != key {
			t.Fatal("payload included")
		}
		ip[21]++
		if HeaderTrace(ip) == key {
			t.Fatal("packet type ignored")
		}
	}
}

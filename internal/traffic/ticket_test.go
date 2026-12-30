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

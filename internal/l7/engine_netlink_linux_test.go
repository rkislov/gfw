package l7

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestClassifierNetlinkControlAndZeroID(t *testing.T) {
	// No sockets are opened: an attempted verdict increments Denied and
	// the deliberately invalid fd also increments Errors on send failure.
	e := &Engine{fd: -1}
	header := func(b []byte) []byte {
		native.PutUint32(b, uint32(len(b)))
		return b
	}
	ack := header(message(unix.NLMSG_ERROR))
	clear(ack[16:])
	if _, ok := e.decodeMessage(ack); ok || e.Status().Errors != 0 {
		t.Fatal("ACK treated as packet or fault", e.Status())
	}
	native.PutUint32(ack[16:], ^uint32(unix.ENOENT-1))
	packet := func() []byte {
		return header(attr(message(packetMsg), 1, []byte{0, 0, 0, 0, 8, 0, 2}))
	}
	truncated := packet()
	native.PutUint32(truncated, uint32(len(truncated)+1))
	wrongQueue := packet()
	network.PutUint16(wrongQueue[18:], AuditQueue)
	short := packet()
	native.PutUint32(short, 20)
	for i, b := range [][]byte{
		ack, ack[:16], header(message(unix.NLMSG_DONE)), nil,
		header(message(packetMsg)), header(attr(message(packetMsg), 1, []byte{0, 0, 0, 0})),
		truncated, wrongQueue, short,
	} {
		if f, ok := e.decodeMessage(b); ok || f.hasID {
			t.Fatal("invented packet ID", i)
		}
		if s := e.Status(); s.Errors != uint64(i+1) || s.Denied != 0 || s.Packets != 0 {
			t.Fatal("verdict on a non-packet", i, s)
		}
	}
	// A genuine zero ID still owns a verdict, even if the remaining
	// metadata is malformed and policy demands a drop.
	if f, ok := e.decodeMessage(packet()); ok || !f.hasID || f.id != 0 || e.Status().Denied != 1 {
		t.Fatal("missing verdict on invalid packet zero", e.Status())
	}
	ip := attr(attr(nil, 1, []byte{192, 0, 2, 1}), 2, []byte{192, 0, 2, 2})
	ct := attr(nil, 1, attr(nil, 1, ip))
	ct = attr(ct, 12, network.AppendUint32(nil, 99))
	ct = attr(ct, 22, native.AppendUint64(nil, 5))
	valid := header(attr(attr(packet(), 11, ct), 10, []byte("payload")))
	if f, ok := e.decodeMessage(valid); !ok || !f.hasID || f.id != 0 || f.label != 5 || e.Status().Packets != 2 || e.Status().Denied != 1 {
		t.Fatal("valid packet zero refused", f, e.Status())
	}
}

func TestClassifierDrainsInputOnClose(t *testing.T) {
	// Delay the reader's last dispatch until Close has begun. No policy is
	// installed, so each frame must get its own explicit drop, including ID 0.
	e := &Engine{fd: -1}
	s := &shard{Engine: e, input: make(chan frame, 64)}
	e.workers = []*shard{s}
	for i := range 34 {
		s.input <- frame{id: uint32(i)}
	}
	e.reader.Go(func() {
		for !e.closed.Load() {
			runtime.Gosched()
		}
		s.input <- frame{id: 34}
	})
	e.wg.Go(s.run)
	e.Close()
	e.Close()
	if len(s.input) != 0 || s.replyCount != 0 || s.replyBytes != 0 || e.denied.Load() != 35 || e.faults.Load() != 70 {
		t.Fatalf("unfinished decisions after shutdown: queued=%d buffered=%d %+v", len(s.input), s.replyCount, e.Status())
	}
}

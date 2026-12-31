package l7

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestAuditBurstOwnership(t *testing.T) {
	for depth, want := range map[uint32]int{4096: 1024, 8192: 2048, 16384: 4096, 131072: 4096} {
		b := auditBuffers(depth)
		for i := range b {
			if len(b[i].events) != want || len(b[i].ids) != want {
				t.Fatal(depth, i)
			}
		}
		annotate := func(e *traffic.Event) { e.Rule = "matched" }
		b[0].put(want-1, 0xffffffff, traffic.Event{Direction: "original"}, annotate)
		b[1].put(want-1, 0, traffic.Event{Direction: "reply"}, nil)
		if b[0].ids[want-1] != 0xffffffff || b[0].events[want-1].Rule != "matched" || b[0].events[want-1].Direction != "original" ||
			b[1].ids[want-1] != 0 || b[1].events[want-1].Rule != "" || b[1].events[want-1].Direction != "reply" {
			t.Fatal("reader overwrote outstanding WAL burst")
		}
	}
}

func TestInspectionPressureRows(t *testing.T) {
	for _, line := range []string{"44000 1 2048 2 65531 0 0", "43150 1 30000 2 65531 0 0 1", "44052 1 30000 2 65531 0 0 1",
		"44000 1 bad 2 65531 0 0 1", "44000 1 2047 2 65531 0 0 1"} {
		if inspectionBusy(line) || !inspectionBusy(line+"\n  43200\t1   2048 2 65531 0 0 1\n") {
			t.Fatal(line)
		}
	}
}

func TestClassifierBuffer(t *testing.T) {
	var buf classifierBuffer
	for _, n := range []int{2048, 2049, 65535, 40} {
		packet := bytes.Repeat([]byte{byte(n)}, n)
		msg := buf.request(7, packet, 12345)
		if len(msg) != 18+n || binary.BigEndian.Uint64(msg) != 7 || binary.BigEndian.Uint64(msg[8:]) != 12345 ||
			int(binary.BigEndian.Uint16(msg[16:])) != n || !bytes.Equal(msg[18:], packet) {
			t.Fatalf("malformed request of %d bytes", n)
		}
	}
	line := []byte("TLS\tYouTube\tMedia\n")
	result, err := classifierReply(line)
	clear(line)
	if err != nil || result != (Class{"TLS", "YouTube", "Media"}) {
		t.Fatal(result, err)
	}
	for _, raw := range []string{"", "\t\t\n", "a\tb\tc\td\n", "a\tb\n", "a\t|\tc\n", "a\tb\tc\r\n", "a\tb\tc\x00\n"} {
		if _, err := classifierReply([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

// Keep a reference for the former temporary passed to the callback.
func temporaryEvent(b *auditBurst, i int, id uint32, e traffic.Event, annotate func(*traffic.Event)) {
	if annotate != nil {
		annotate(&e)
	}
	b.ids[i], b.events[i] = id, e
}

func BenchmarkAuditBurstPut(b *testing.B) {
	for name, put := range map[string]func(*auditBurst, int, uint32, traffic.Event, func(*traffic.Event)){
		"temporary": temporaryEvent, "slot": (*auditBurst).put,
	} {
		b.Run(name, func(b *testing.B) {
			buffers := auditBuffers(4096)
			annotate := func(e *traffic.Event) { e.Rule = "matched" }
			i := 0
			for b.Loop() {
				put(&buffers[0], i, uint32(i), traffic.Event{Direction: "reply"}, annotate)
				i = (i + 1) % 1024
			}
		})
	}
}

func BenchmarkAuditBurstMemory(b *testing.B) {
	for _, depth := range []uint32{4096, 16384} {
		b.Run(strconv.Itoa(int(depth)), func(b *testing.B) {
			var buffers [2]auditBurst
			for b.Loop() {
				buffers = auditBuffers(depth)
			}
			if len(buffers[0].ids) == 0 {
				b.Fatal(depth)
			}
		})
	}
}

func BenchmarkInspectionPressure(b *testing.B) {
	queues := strings.Repeat("43150 1 8000 2 65531 0 0 1 1\n", 8) + strings.Repeat("44000 1 2047 2 65531 0 0 1 1\n", 12)
	for b.Loop() {
		if inspectionBusy(queues) {
			b.Fatal("unexpected pressure")
		}
	}
}

func BenchmarkClassifierWire(b *testing.B) {
	var buf classifierBuffer
	packet, line := make([]byte, 1500), []byte("TLS\tYouTube\tMedia\n")
	for b.Loop() {
		_ = buf.request(7, packet, 12345)
		_, _ = classifierReply(line)
	}
}

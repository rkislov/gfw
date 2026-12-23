//go:build linux

package traffic

import (
	"encoding/binary"
	"testing"
)

func TestLogBindBatching(t *testing.T) {
	for _, ct := range []bool{false, true} {
		b := logBindRequest(ct)
		a := attributes(b[20:])
		if u16(b[18:20]) != Group || u32(a[3]) != 16384 || u32(a[4]) != 5 || u32(a[5]) != 32 || u16(a[6])&1 == 0 || (u16(a[6])&4 != 0) != ct {
			t.Fatalf("invalid NFLOG config: %v", a)
		}
	}
}

func BenchmarkNFLogDecode(b *testing.B) {
	var c Collector
	label := []byte("gfw:1:input:drop:demo")
	buf := make([]byte, 28)
	binary.NativeEndian.PutUint16(buf, uint16(len(label)+4))
	binary.NativeEndian.PutUint16(buf[2:], 10)
	copy(buf[4:], label)
	b.ReportAllocs()
	for b.Loop() {
		if e, ok := c.parseLog(attributes(buf), 1); !ok || e.Rule != "demo" {
			b.Fatal(e)
		}
	}
}

func TestAttributeBounds(t *testing.T) {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw, 4)
	binary.NativeEndian.PutUint16(raw[2:], 0xffff)
	binary.NativeEndian.PutUint16(raw[4:], 6)
	binary.NativeEndian.PutUint16(raw[6:], 0x8002)
	binary.BigEndian.PutUint16(raw[8:], 443)
	binary.NativeEndian.PutUint16(raw[12:], 99)
	fields := attributes(raw)
	if u16(fields[2]) != 443 || cap(fields[2]) != 2 {
		t.Fatal(fields)
	}
	var c Collector
	fields[10] = []byte("gfw:1:input:drop:demo:unexpected")
	if _, ok := c.parseLog(fields, 0); ok {
		t.Fatal("extra field accepted")
	}
}

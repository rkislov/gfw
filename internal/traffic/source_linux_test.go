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

func TestNATPrefixes(t *testing.T) {
	var c Collector
	for _, action := range []string{"snat", "dnat", "masquerade"} {
		a := attrSet{10: []byte("gfw:12:nat:" + action + ":@nat-one\x00"), 9: []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 80, 0, 53}}
		e, ok := c.parseLog(a, 11)
		if !ok || e.Kind != "rule" || e.Direction != "nat" || e.Action != action || e.Rule != "@nat-one" || e.Revision != 12 || e.NAT || e.DestinationPort != 53 || e.Source != "192.0.2.1" {
			t.Fatal(e)
		}
	}
	for _, part := range []string{"forward:snat:@nat-web", "nat:accept:@nat-web", "nat:snat:other", "nat:dnat:@nat-", "nat:dnat:@nat-bad name", "nat:no_snat:@nat-vpn"} {
		if _, ok := c.parseLog(attrSet{10: []byte("gfw:12:" + part)}, 11); ok {
			t.Fatal(part)
		}
	}
}

func TestSessionNFLOG(t *testing.T) {
	var c Collector
	var a attrSet
	a[10] = []byte("gfw:42:forward:session:lan")
	e, ok := c.parseLog(a, 11)
	if !ok || !e.sessionStart || e.Action != "accept" || e.Rule != "lan" || e.Revision != 42 {
		t.Fatal(e, ok)
	}
}

func TestDeniedReplyDirection(t *testing.T) {
	var c Collector
	for _, state := range []byte{0, 1, 2, 3, 4} {
		a := attrSet{10: []byte("gfw:77:forward:drop:@quarantine"), 19: []byte{0, 0, 0, state}}
		e, ok := c.parseLog(a, 11)
		if !ok || (e.Direction == "reply") != (state >= 3) || e.Action != "drop" {
			t.Fatal(state, e)
		}
	}
}

func TestLocalAuditPrefix(t *testing.T) {
	c := &Collector{}
	for _, hook := range []string{"input", "output", "forward", "nat"} {
		a := attrSet{10: []byte("gfw:5:" + hook + ":observed:@local"), 9: []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 53, 0, 54, 0, 8, 0, 0}}
		e, ok := c.parseLog(a, 11)
		if hook == "forward" || hook == "nat" {
			if ok {
				t.Fatal(hook)
			}
			continue
		}
		if !ok || e.Direction != hook || e.Action != "observed" || e.DestinationPort != 54 || e.Packets == nil || *e.Packets != 1 {
			t.Fatal(e)
		}
	}
}

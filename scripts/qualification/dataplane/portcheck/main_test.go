package main

import (
	"bytes"
	"fmt"
	"testing"
)

const tag = "de5f4e11"

func testFrame(reply bool, ids ...int) []byte {
	b := make([]byte, 42+size*len(ids))
	be.PutUint16(b[12:], 0x800)
	b[14] = 0x45
	b[23] = 17
	be.PutUint16(b[16:], uint16(len(b)-14))
	be.PutUint16(b[38:], uint16(len(b)-34))
	src, dst := uint32(gateway), uint32(debian)
	a, c := uint16(41204+((ids[0]>>4)&3)), uint16(41236)
	if reply {
		src, dst = dst, src
		a, c = c, a
	}
	be.PutUint32(b[26:], src)
	be.PutUint32(b[30:], dst)
	be.PutUint16(b[34:], a)
	be.PutUint16(b[36:], c)
	for i, id := range ids {
		q := b[42+size*i:]
		be.PutUint16(q, uint16(id/64))
		q[2] = 1
		if reply {
			q[2] = 0x81
			q[3] = 0x80
		}
		q[12] = 8
		q[21] = 8
		copy(q[13:], fmt.Sprintf("%08x", id))
		copy(q[22:], tag)
	}
	return b
}
func TestMatchIdentity(t *testing.T) {
	o := newTrace(tag, 128, true)
	for _, n := range []int{17, 18, 0, 85, 127} {
		if !o.packet(testFrame(false, n)[:96], 1442, 1000) {
			t.Fatal(n)
		}
	}
	for _, ids := range [][]int{{18, 17}, {85}, {127}, {0}} {
		p := testFrame(true, ids...)
		if !o.packet(p, len(p), 1900) {
			t.Fatal(ids)
		}
	}
	if o.samples != 5 || o.quantile(99) != 900 || o.peak != 900 || o.q.unique != 5 || o.r.unique != 5 || o.joined != 1 || o.reversed != 0 {
		t.Fatal("incorrect delivery")
	}
	if !o.packet(testFrame(true, 17), 1442, 2000) || o.r.repeats != 1 || o.r.firstRepeat != 17 || o.samples != 5 {
		t.Fatal("duplicate")
	}
	if !o.packet(testFrame(true, 33), 1442, 2001) || o.reversed != 1 {
		t.Fatal("orphaned response")
	}
}
func TestRejectMismatches(t *testing.T) {
	for _, k := range []int{12, 14, 20, 23, 26, 30, 34, 36, 38, 42, 44, 54, 55, 63, 64, 71, size + 71} {
		p := testFrame(true, 18, 17)
		p[k] ^= 0xff
		if newTrace(tag, 100, false).packet(p, len(p), 1) {
			t.Fatalf("offset %d", k)
		}
	}
	for _, ids := range [][]int{{18, 16, 81, 48}, {100}, {maxID}} {
		p := testFrame(false, ids...)
		if newTrace(tag, 100, false).packet(p, len(p), 1) {
			t.Fatal(ids)
		}
	}
	for _, n := range []int{0, 41, 71, 72, 96, size + 71} {
		if newTrace(tag, 100, true).packet(testFrame(true, 1, 2)[:n], 2*size+42, 1) {
			t.Fatal(n)
		}
	}
}
func TestRecords(t *testing.T) {
	var buf bytes.Buffer
	h := make([]byte, 24)
	h[0] = 0xd4
	h[1] = 0xc3
	h[2] = 0xb2
	h[3] = 0xa1
	h[4] = 2
	h[6] = 4
	h[20] = 1
	buf.Write(h)
	for i := 0; i < 2; i++ {
		record := make([]byte, 16)
		record[0] = byte(i + 1)
		record[8] = 96
		record[12] = 0xa2
		record[13] = 5
		buf.Write(record)
		buf.Write(testFrame(i == 1, 0)[:96])
	}
	for _, n := range []int{0, 23, 25, 40, 104, 144, buf.Len() - 1} {
		if newTrace(tag, 1, true).read(bytes.NewReader(buf.Bytes()[:n])) == nil {
			t.Fatal(n)
		}
	}
	o := newTrace(tag, 1, true)
	if e := o.read(&buf); e != nil || o.frames != 2 || o.invalid != 0 || o.peak != 1e6 || o.quantile(99) != 100000 {
		t.Fatal(e, o.peak)
	}
}

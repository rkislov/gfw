package traffic

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestRingOwnership(t *testing.T) {
	b := make([]byte, ringSize)
	d := make([]byte, 8)
	for i := range 12 {
		off := (i % 4) * ringSlot
		b[off], b[off+1] = 3, byte(i)
		seq := uint32(i + 1)
		binary.BigEndian.PutUint32(d, seq)
		binary.BigEndian.PutUint32(d[4:], 128)
		got, err := ringFrame(b, d, seq)
		if err != nil || len(got) != 128 || got[1] != byte(i) {
			t.Fatal(seq, got, err)
		}
		if _, err = ringFrame(b, d, seq+1); err == nil {
			t.Fatal("stale descriptor")
		}
	}
	for _, size := range []uint32{0, 127, 129, ringSlot + 128} {
		binary.BigEndian.PutUint32(d[4:], size)
		if _, err := ringFrame(b, d, 12); err == nil {
			t.Fatal(size)
		}
	}
	if _, err := ringFrame(b, d[:7], 12); err == nil {
		t.Fatal("short descriptor")
	}
}

func TestWorkerStageRecovery(t *testing.T) {
	t.Setenv("GFW_PACKET_WAL", "workers")
	c, path := testSpool(t)
	dir := filepath.Dir(path)
	if e := c.initFiles(dir); e != nil {
		t.Fatal(e)
	}
	// Simulate process loss after staging but before allocating a FIFO tail.
	blocks := encodeLanes([]Event{{Kind: "vpp", worker: 1}, {Kind: "vpp", worker: 2}}, true)
	s, e := c.prepareWorkers(t.Context(), blocks)
	if e != nil || len(s.paths) != 2 {
		t.Fatal(s, e)
	}
	if e = c.initFiles(dir); e != nil {
		t.Fatal(e)
	}
	for _, p := range s.paths {
		if _, e = os.Stat(p); !os.IsNotExist(e) {
			t.Fatal(p, e)
		}
	}
	if b, e := c.ExportBulk(t.Context()); e != nil || b.Count != 0 {
		t.Fatal(b.Count, e)
	}
}

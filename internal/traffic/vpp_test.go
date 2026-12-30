package traffic

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func vppFixture() []byte {
	r := make([]byte, 48)
	copy(r, []byte{1, 0, 4, 17, 0, 48})
	copy(r[8:], []byte{192, 0, 2, 1})
	copy(r[24:], []byte{198, 51, 100, 2})
	binary.BigEndian.PutUint16(r[42:], 443)
	return r
}
func TestVPPDecode(t *testing.T) {
	r := vppFixture()
	r6 := vppFixture()
	r6[1], r6[2] = 1, 6
	b, err := decodeVPP(append(r, r6...), 1)
	if err != nil || len(b) != 2 || b[0].Source != "192.0.2.1" || b[0].DestinationPort != 443 || b[1].Direction != "lan" || b[0].Direction != "wan" || b[1].Destination != "c633:6402::" {
		t.Fatal(b, err)
	}
	for _, bad := range [][]byte{nil, r[:47], append(r, 1), make([]byte, 48*257), make([]byte, 48)} {
		if _, e := decodeVPP(bad, 0); e == nil {
			t.Fatal("accepted malformed frame")
		}
	}
}
func TestVPPCommitFence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux SOCK_SEQPACKET")
	}
	dir, err := os.MkdirTemp("/tmp", "gfw-vpp-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	db, reader, err := openSpool(filepath.Join(dir, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer reader.Close()
	c := Collector{db: db, reader: reader, run: "test"}
	// Simulate the filesystem entry left by a killed collector.
	stale, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(dir, "vpp.sock"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	stop, err := c.ServeVPP(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if second, err := c.ServeVPP(dir); err == nil {
		second()
		t.Fatal("replaced a live listener")
	}
	send := func(row []byte, ok bool) {
		t.Helper()
		conn, e := net.Dial("unixpacket", filepath.Join(dir, "vpp.sock"))
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, e = conn.Write(row); e != nil {
			t.Fatal(e)
		}
		var ack [1]byte
		n, e := conn.Read(ack[:])
		if (e == nil && n == 1 && ack[0] == 1) != ok {
			t.Fatalf("expected ack %v got %v %v", ok, ack, e)
		}
	}
	send(vppFixture(), false)
	c.SetAuditReady(true)
	send(make([]byte, 47), false)
	send(append(vppFixture(), vppFixture()...), true)
	b, e := c.Peek(t.Context())
	if e != nil || len(b.Events) != 2 || b.Events[0].Kind != "vpp" || b.Events[0].EventID == b.Events[1].EventID {
		t.Fatal(b, e)
	}
	if _, e = db.Exec("UPDATE queue_config SET capacity=10000"); e != nil {
		t.Fatal(e)
	}
	if e = c.appendBatch(t.Context(), make([]Event, 9998), true); e != nil {
		t.Fatal(e)
	}
	send(vppFixture(), false)
	if s := c.PacketAuditStats(); s.VPPEgress != 2 || s.VPPErrors != 3 || s.Committed != 0 {
		t.Fatal(s)
	}
	if e = c.appendBatch(t.Context(), []Event{{Kind: "rule"}}, false); e != errAwaitExport {
		t.Fatal("evicted VPP without ACK", e)
	}
}

func TestVPPPolicyFrame(t *testing.T) {
	r := append(vppFixture(), make([]byte, 64)...)
	r[0], r[6], r[7] = 2, 2, 32
	copy(r[48:], "block-443")
	other := append([]byte(nil), r...)
	other[7] = 1
	if _, err := decodeVPP(append(r, other...), 1); err == nil {
		t.Fatal("mixed worker IDs in one VPP frame")
	}
	b, err := decodeVPP(r, 1)
	if err != nil || b[0].Rule != "block-443" || b[0].Action != "drop" {
		t.Fatal(err, b)
	}
	for _, f := range []func([]byte){
		func(row []byte) { row[6] = 0 },
		func(row []byte) { row[7] = 33 },
		func(row []byte) { row[6] = 3 },
		func(row []byte) { row[49] = 0 },
		func(row []byte) { clear(row[48:]) },
	} {
		bad := append([]byte(nil), r...)
		f(bad)
		if _, err := decodeVPP(bad, 1); err == nil {
			t.Fatal("invalid verdict accepted")
		}
	}
}

func TestVPPPrivateTicketTrace(t *testing.T) {
	r := append(vppFixture(), make([]byte, 80)...)
	r[0] = 3
	copy(r[112:], []byte{4, 17, 0, 48, 1, 2, 3, 4})
	plain, e := decodeVPP(r, 1)
	if e != nil {
		t.Fatal(e)
	}
	r[0] = 4
	binary.BigEndian.PutUint32(r[112:], TicketBase+77)
	got, e := decodeVPP(r, 1)
	if e != nil || got[0].Ticket != TicketBase+77 || got[0].Trace == "" || got[0].Trace != plain[0].Trace {
		t.Fatal(e, got, plain)
	}
}

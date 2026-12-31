package traffic

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This test only uses a private socket and memfd in the temporary directory.
func TestVPPDPIHandshakeAndACK(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gfw-dpi-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	c, _ := testSpool(t)
	c.SetAuditReady(true)
	stop, err := c.ServeVPP(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	connect := func() *net.UnixConn {
		t.Helper()
		conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: filepath.Join(dir, "vpp.sock"), Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	send := func(conn *net.UnixConn, payload []byte) {
		t.Helper()
		if n, err := conn.Write(payload); err != nil || n != len(payload) {
			t.Fatal(n, err)
		}
	}
	expectClose := func(conn *net.UnixConn) {
		t.Helper()
		var ack [8]byte
		if n, err := conn.Read(ack[:]); n != 0 || err == nil || os.IsTimeout(err) {
			t.Fatal("unexpected ACK or stall", n, err)
		}
	}
	negotiate := func(hello string, want int) (*net.UnixConn, []byte) {
		t.Helper()
		conn := connect()
		send(conn, []byte(hello))
		var ack [1]byte
		rights := make([]byte, unix.CmsgSpace(4))
		n, oob, flags, _, err := conn.ReadMsgUnix(ack[:], rights)
		if err != nil || n != 1 || ack[0] != 1 || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
			t.Fatal(n, flags, err)
		}
		msgs, err := unix.ParseSocketControlMessage(rights[:oob])
		if err != nil || len(msgs) != 1 {
			t.Fatal(err)
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			t.Fatal(err)
		}
		fd := fds[0]
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Size != int64(want) {
			t.Fatal(err, st.Size)
		}
		seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
		const mask = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL
		if err != nil || seals&mask != mask {
			t.Fatal(err, seals)
		}
		mem, err := unix.Mmap(fd, 0, want, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Munmap(mem) })
		return conn, mem
	}
	desc := func(seq, size uint32) []byte {
		return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, seq), size)
	}
	for _, input := range [][]byte{dpiFixture(5, 1), []byte("GFWdpi1"), []byte("GFWdpi1\x01x")} {
		conn := connect()
		send(conn, input)
		expectClose(conn)
	}
	legacy, old := negotiate("GFWring\x01", ringSize)
	copy(old, dpiFixture(5, 1))
	send(legacy, desc(1, 256))
	expectClose(legacy)
	for _, bad := range [][]byte{desc(1, 128), desc(1, 65536+256), desc(1, 256)[:7], append(desc(1, 256), 0)} {
		conn, mem := negotiate("GFWdpi1\x01", dpiRingSize)
		copy(mem, dpiFixture(5, 1))
		send(conn, bad)
		expectClose(conn)
	}
	conn, mem := negotiate("GFWdpi1\x01", dpiRingSize)
	copy(mem, bytes.Repeat(dpiFixture(6, 5), 256))
	d := desc(1, 65536)
	send(conn, d)
	var ack [8]byte
	if n, err := conn.Read(ack[:]); err != nil || n != 8 || !bytes.Equal(ack[:], d) {
		t.Fatal(n, err, ack)
	}
	copy(mem[65536:], dpiFixture(5, 1))
	send(conn, desc(2, 256))
	expectClose(conn)
	b, err := c.ExportBulk(t.Context())
	if err != nil || b.Count != 256 || !b.Protected {
		t.Fatal(b.Count, err)
	}
	stats := c.PacketAuditStats()
	if stats.RingFrames != 1 || stats.RingRows != 256 || stats.VPPDenied != 256 || stats.VPPEgress != 0 {
		t.Fatal(stats)
	}
}

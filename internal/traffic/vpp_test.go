package traffic

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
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

func TestVPPCommittedFrameMetrics(t *testing.T) {
	c := Collector{}
	frame := sampleFrame(256)
	for i := range 256 {
		frame[128*i+1] = byte(i % 2)
		frame[128*i+7] = 32
		if i%4 == 0 {
			frame[128*i+6] = 2
		}
	}
	var counters [256][2]uint64
	var counts vppCounts
	rows, err := decodeVPPFrame(nil, counters[:], frame, 1, &counts)
	if err != nil {
		t.Fatal(err)
	}
	c.recordVPP(rows, counts)
	// The same socket can deliver a shorter frame with different counters.
	frame[5], frame[6] = 79, 1
	*rows[0].Packets = 77
	rows, err = decodeVPPFrame(rows, counters[:], frame[:128], 2, &counts)
	if err != nil || len(rows) != 1 || *rows[0].Bytes != 79 || *rows[0].Packets != 1 {
		t.Fatal(err, rows)
	}
	c.recordVPP(rows, counts)
	legacy, err := decodeVPPFrame(rows, counters[:], vppFixture(), 1, &counts)
	if err != nil {
		t.Fatal(err)
	}
	c.recordVPP(legacy, counts)
	s := c.PacketAuditStats()
	if s.VPPDenied != 64 || s.VPPEgress != 194 || len(s.Workers) != 1 || s.Workers[32] != 257 ||
		s.WorkerDetails[32] != (WorkerStats{LAN: 128, WAN: 129, Denied: 64}) {
		t.Fatal(s)
	}
}

func TestVPPFrameTraceAndRuleOwnership(t *testing.T) {
	frame := sampleFrame(256)
	for i := range 256 {
		r := frame[i*128:]
		if i%2 == 1 {
			r[6] = 2
			clear(r[48:112])
			copy(r[48:], "@default")
		}
	}
	rows, err := decodeVPP(frame, 10)
	if err != nil {
		t.Fatal(err)
	}
	// A later permit must not inherit the special drop-only name.
	frame[128+6] = 1
	if _, err := decodeVPP(frame, 10); err == nil {
		t.Fatal("accepted @default as permit")
	}
	frame[128+6] = 2
	frame[3*128+111] = 1
	if _, err := decodeVPP(frame, 10); err == nil {
		t.Fatal("ignored changed name padding")
	}
	clear(frame)
	for i := range rows {
		tag := [16]byte{4, 17}
		binary.BigEndian.PutUint32(tag[2:], uint32(i))
		if rows[i].Trace != traceDigest(tag[:]) || rows[i].Rule != [2]string{"allow-web", "@default"}[i%2] || rows[i].Action != [2]string{"egress", "drop"}[i%2] {
			t.Fatalf("record %d changed after slot reuse: %+v", i, rows[i])
		}
	}
}

func TestVPPRepeatedTraceKeepsDistinctTickets(t *testing.T) {
	frame := sampleFrame(2)
	for i := range 2 {
		r := frame[i*128:]
		r[0] = 4
		binary.BigEndian.PutUint32(r[112:], TicketBase+uint32(i)+1)
		clear(r[116:128])
	}
	rows, err := decodeVPP(frame, 10)
	tag := [16]byte{4, 17, 0, 48}
	if err != nil || rows[0].Trace != traceDigest(tag[:]) || rows[1].Trace != rows[0].Trace || rows[0].Ticket != TicketBase+1 || rows[1].Ticket != TicketBase+2 {
		t.Fatal(err, rows)
	}
}

func TestVPPConcurrentEventIDs(t *testing.T) {
	c := Collector{run: "abc", device: "gw", boot: "boot1", namespace: "vpp"}
	c.audit.vppSerial.Store(98)
	var wg sync.WaitGroup
	var frames [4][256]Event
	for i := range frames {
		wg.Go(func() { c.prepareVPP(frames[i][:]) })
	}
	wg.Wait()
	seen := map[string]bool{}
	for i := range frames {
		for j := range frames[i] {
			e := &frames[i][j]
			if e.Device != c.device || e.Boot != c.boot || e.Namespace != c.namespace || seen[e.EventID] {
				t.Fatal(e)
			}
			seen[e.EventID] = true
		}
	}
	for i := range len(frames) * len(frames[0]) {
		id := "abc-v-" + strconv.Itoa(99+i)
		if !seen[id] {
			t.Fatal("missing", id)
		}
	}
}

func TestVPPMissingLaneRejectsFrame(t *testing.T) {
	c := Collector{run: "abc"}
	in := &Collector{}
	in.SetAuditReady(true)
	c.lanes.Store(&PacketLanes{Queues: []*Collector{in}})
	result := make(chan error, 1)
	ch := make(chan vppFrame, 1)
	ch <- vppFrame{events: []Event{{Kind: "vpp", Action: "egress"}}, result: result}
	close(ch)
	c.writeVPP(t.Context(), ch)
	if err := <-result; err != errAwaitExport {
		t.Fatal("expected unavailable output WAL", err)
	}
}

func TestVPPReaderHandoffFence(t *testing.T) {
	c, _ := testSpool(t)
	c.SetAuditReady(true)
	q := newVPPQueue()
	tx, err := c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	done := make(chan error, vppMaxReaders)
	submit := func(worker int) {
		result := make(chan error, 1)
		rows := []Event{{Kind: "vpp", At: 1, Rule: strconv.Itoa(worker), worker: uint8(worker)}}
		done <- q.commit(t.Context(), c, rows, result)
	}
	await := func(waiting int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(q.writer) != 1 || len(q.frames) != waiting {
			if len(done) > 0 || time.Now().After(deadline) {
				t.Fatal("expected blocked WAL", waiting, len(q.frames), len(done))
			}
			time.Sleep(time.Millisecond)
		}
	}
	go submit(0)
	await(0)
	for id := 1; id < vppMaxReaders; id++ {
		go submit(id)
	}
	await(vppMaxReaders - 1)
	if len(done) != 0 {
		t.Fatal("reader completed before WAL")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(5 * time.Second)
	for range vppMaxReaders {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-timeout:
			t.Fatal("lost commit result")
		}
	}
	b, err := c.ExportBulk(t.Context())
	if err != nil || b.Count != vppMaxReaders || !b.Protected {
		t.Fatal(err, b.Count)
	}
	seen := map[string]bool{}
	for range b.Count {
		event, next, err := readRow(b.Body)
		if err != nil || seen[event.Rule] {
			t.Fatal(err, event.Rule)
		}
		seen[event.Rule] = true
		b.Body = next
	}
	c.SetAuditReady(false)
	submit(1)
	if err := <-done; err != errAwaitExport {
		t.Fatal("unexpected ACK with audit off", err)
	}
}

// CPU and heap cost of a frame including IDs, journal encoding and metrics,
// excluding the socket exchange and durable storage.
func BenchmarkVPPFrame(b *testing.B) {
	for _, size := range []int{1, 16, 256} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			frame := sampleFrame(size)
			for i := range size {
				frame[128*i+1] = byte(i % 2)
				if i%7 == 1 {
					frame[128*i+6] = 2
				}
			}
			c := Collector{run: "0123456789abcdef0123456789abcdef"}
			c.audit.vppSerial.Store(1_000_000_000)
			events := make([]Event, 0, size)
			var counters [256][2]uint64
			buf := make([]byte, 0, size*320)
			b.ReportAllocs()
			for b.Loop() {
				var err error
				var counts vppCounts
				events, err = decodeVPPFrame(events, counters[:], frame, 10, &counts)
				if err != nil {
					b.Fatal(err)
				}
				c.prepareVPP(events)
				buf = buf[:0]
				for i := range events {
					buf = appendRow(buf, &events[i])
				}
				c.recordVPP(events, counts)
			}
		})
	}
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

func TestVPPShutdownDrainsAcceptedFrame(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux SOCK_SEQPACKET")
	}
	dir, err := os.MkdirTemp("/tmp", "gfw-stop-")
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
	path := filepath.Join(dir, "vpp.sock")
	peer, err := net.Dial("unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	until := time.Now().Add(10 * time.Second)
	peer.SetDeadline(until)
	// Fence the commit after the socket has delivered a complete frame.
	c.publish.Lock()
	unlock := sync.OnceFunc(c.publish.Unlock)
	defer unlock()
	if _, err = peer.Write(vppFixture()); err != nil {
		t.Fatal(err)
	}
	wait := func(cond func() bool) {
		t.Helper()
		for !cond() {
			if time.Now().After(until) {
				t.Fatal("timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	wait(func() bool { return c.audit.vppSerial.Load() == 1 })
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	wait(func() bool { _, err := os.Stat(path); return os.IsNotExist(err) })
	if !testing.Short() {
		// Still inside the module's receive budget after a stalled commit.
		time.Sleep(5500 * time.Millisecond)
	}
	unlock()
	var ack [1]byte
	if n, err := peer.Read(ack[:]); err != nil || n != 1 || ack[0] != 1 {
		t.Fatal("missing durable ACK", n, ack, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown blocked")
	}
	b, err := c.Peek(t.Context())
	if err != nil || len(b.Events) != 1 || b.Events[0].Kind != "vpp" {
		t.Fatal("lost frame during shutdown", b, err)
	}
}

func TestVPPFullWorkerSetReconnect(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux SOCK_SEQPACKET")
	}
	dir := filepath.Join(t.TempDir(), "runtime")
	c, _ := testSpool(t)
	c.SetAuditReady(true)
	stop, err := c.ServeVPP(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	connect := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("unixpacket", filepath.Join(dir, "vpp.sock"), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Write(vppFixture()); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	ack := func(conn net.Conn) {
		t.Helper()
		var reply [1]byte
		if n, err := conn.Read(reply[:]); err != nil || n != 1 || reply[0] != 1 {
			t.Fatal("lost worker ACK", n, err)
		}
	}
	first := connect()
	ack(first)
	for i := 1; i < vppMaxReaders; i++ {
		ack(connect())
	}
	next := connect()
	// No reader slot until the previous session retires.
	next.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var b [1]byte
	if _, err := next.Read(b[:]); !os.IsTimeout(err) {
		t.Fatal("expected queued reconnect", err)
	}
	next.SetReadDeadline(time.Now().Add(5 * time.Second))
	first.Close()
	ack(next)
	stop() // Also interrupt the saturated accept loop.
	if c.audit.vppErrors.Load() != 0 || c.audit.vppSerial.Load() != vppMaxReaders+1 {
		t.Fatal("unexpected reconnect error or serial")
	}
}

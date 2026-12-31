package traffic

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the receiver independently of Linux memfd support. Each Pipe
// write is exactly one descriptor. The real seqpacket handshake also has
// a Linux-only test.
type vppRingPeer struct {
	t *testing.T
	*Collector
	conn    net.Conn
	mem     []byte
	done    chan struct{}
	release func()
}

func ringDesc(seq, size uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, seq), size)
}

func startVPPPeer(t *testing.T, size int, wrap func(net.Conn) net.Conn) *vppRingPeer {
	t.Helper()
	t.Setenv("GFW_AUDIT_ASYNC", "0")
	c, _ := testSpool(t)
	c.SetAuditReady(true)
	peer, receiver := net.Pipe()
	if wrap != nil {
		receiver = wrap(receiver)
	}
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c.publish.Lock()
	p := &vppRingPeer{t: t, Collector: c, conn: peer, mem: make([]byte, size), done: make(chan struct{}), release: sync.OnceFunc(c.publish.Unlock)}
	go func() {
		defer close(p.done)
		defer receiver.Close()
		c.receiveVPPRing(t.Context(), receiver, p.mem, 1, newVPPQueue())
	}()
	t.Cleanup(func() {
		p.release()
		peer.Close()
		p.finish()
	})
	return p
}

func (p *vppRingPeer) finish() {
	p.t.Helper()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.t.Fatal("stalled ring receiver")
	}
}

func (p *vppRingPeer) send(seq uint32) []byte {
	p.t.Helper()
	r := sampleFrame(1)
	if len(p.mem) == dpiRingSize {
		r = dpiFixture(6, byte(seq%5)+1)
	}
	binary.BigEndian.PutUint16(r[42:], uint16(seq))
	off := int((seq-1)%ringSlots) * len(p.mem) / ringSlots
	data := bytes.Repeat(r, int(seq))
	copy(p.mem[off:], data)
	desc := ringDesc(seq, uint32(len(data)))
	if n, err := p.conn.Write(desc); err != nil || n != len(desc) {
		p.t.Fatal(seq, n, err)
	}
	return desc
}

func (p *vppRingPeer) ack(want []byte) {
	p.t.Helper()
	var got [8]byte
	if n, err := p.conn.Read(got[:]); err != nil || n != len(got) || !bytes.Equal(got[:], want) {
		p.t.Fatal(n, err, got, want)
	}
}

func (p *vppRingPeer) awaitFirst() {
	p.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for p.audit.vppSerial.Load() == 0 {
		if time.Now().After(deadline) {
			p.t.Fatal("no commit for first frame")
		}
		time.Sleep(time.Millisecond)
	}
}

func (p *vppRingPeer) verify(n int) {
	p.t.Helper()
	want := n * (n + 1) / 2
	stats := p.PacketAuditStats()
	if stats.RingFrames != uint64(n) || stats.RingRows != uint64(want) || stats.VPPEgress+stats.VPPDenied != uint64(want) {
		p.t.Fatal(stats)
	}
	b, err := p.ExportBulk(p.t.Context())
	if err != nil || b.Count != want || want > 0 && !b.Protected {
		p.t.Fatal(err, b.Count)
	}
	for seq := 1; seq <= n; seq++ {
		for range seq {
			row, next, err := readRow(b.Body)
			if err != nil || int(row.DestinationPort) != seq || row.Bytes == nil || *row.Bytes != 48 {
				p.t.Fatal(seq, err, row)
			}
			b.Body = next
		}
	}
}

func TestVPPRingPipeline(t *testing.T) {
	for _, size := range []int{ringSize, dpiRingSize} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			p := startVPPPeer(t, size, nil)
			var acks [8][]byte
			acks[0] = p.send(1)
			p.awaitFirst()
			// Receiving all four must be possible with the first disk
			// transaction blocked. A fifth slot cannot be reused yet.
			for i := 1; i < 4; i++ {
				acks[i] = p.send(uint32(i + 1))
			}
			p.conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			var got [8]byte
			if n, err := p.conn.Read(got[:]); n != 0 || !os.IsTimeout(err) {
				t.Fatal("early ACK", n, err)
			}
			p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			p.release()
			for i := range acks {
				p.ack(acks[i])
				if i < 4 {
					acks[i+4] = p.send(uint32(i + 5))
				}
			}
			p.conn.Close()
			p.finish()
			p.verify(8)
			var commits uint64
			for i := range p.times.sync.buckets {
				commits += p.times.sync.buckets[i].Load()
			}
			if commits < 2 || commits >= 8 || p.times.ack.rows.Load() != 36 || p.audit.vppErrors.Load() != 0 {
				t.Fatal("expected grouped WAL", commits, p.AuditTimings())
			}
		})
	}
}

type failedVPPACK struct {
	net.Conn
	attempts atomic.Int32
}

func (c *failedVPPACK) Write([]byte) (int, error) { c.attempts.Add(1); return 0, io.ErrClosedPipe }

func TestVPPRingPipelineDisconnect(t *testing.T) {
	for _, failure := range []string{"disconnect", "ack-error", "wal-error", "bad-sequence"} {
		t.Run(failure, func(t *testing.T) {
			var failed *failedVPPACK
			p := startVPPPeer(t, dpiRingSize, func(c net.Conn) net.Conn {
				if failure == "ack-error" {
					failed = &failedVPPACK{Conn: c}
					return failed
				}
				return c
			})
			if failure == "wal-error" {
				if _, err := p.db.Exec("CREATE TRIGGER reject_vpp BEFORE INSERT ON spool BEGIN SELECT RAISE(FAIL,'denied'); END;"); err != nil {
					t.Fatal(err)
				}
			}
			first := p.send(1)
			p.awaitFirst()
			second := p.send(2)
			if failure == "bad-sequence" {
				p.send(4)
			} else {
				p.send(3)
				p.send(4)
			}
			if failure == "disconnect" {
				p.conn.Close()
			}
			p.release()
			if failure == "bad-sequence" {
				p.ack(first)
				p.ack(second)
			}
			p.finish()
			want := 4
			switch failure {
			case "wal-error":
				want = 0
			case "bad-sequence":
				want = 2
			case "ack-error":
				if failed.attempts.Load() != 1 {
					t.Fatal("ACK after failed ACK")
				}
			}
			p.verify(want)
			if p.audit.vppErrors.Load() != 1 {
				t.Fatal("missing failure", p.audit.vppErrors.Load())
			}
		})
	}
}

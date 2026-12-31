package traffic

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"
)

type vppDescriptor struct {
	started time.Time
	ack     [8]byte
	size    int
	rows    int
}

// The reader owns descriptor bytes only. One credit per socket slot is
// reserved before Read and released only after the matching ACK was sent.
// A closed producer therefore cannot strand an already received descriptor.
func readVPPDescriptors(conn net.Conn, pending chan<- vppDescriptor, credits chan struct{}, stop <-chan struct{}) {
	defer close(pending)
	var buf [9]byte // detect oversized seqpacket messages even on truncation
	for serial := uint32(1); serial != 0; serial++ {
		select {
		case <-stop:
			return
		case credits <- struct{}{}:
		}
		n, err := conn.Read(buf[:])
		if err != nil {
			return
		}
		d := vppDescriptor{started: time.Now(), size: n}
		copy(d.ack[:], buf[:n])
		// This cannot block: pending and credits have the same capacity.
		pending <- d
		if n != 8 {
			return
		}
	}
}

// Keep one ordered WAL owner per socket. While it waits for the previous
// durable commit, the reader accepts the remainder of the four-slot window.
// Only already available descriptors join a batch. A lockstep producer never
// needs another packet or a coalescing timer to receive its ACK.
func (c *Collector) receiveVPPRing(ctx context.Context, conn net.Conn, mem []byte, worker int, out *vppQueue) {
	pending := make(chan vppDescriptor, ringSlots)
	credits := make(chan struct{}, ringSlots)
	stop := make(chan struct{})
	go readVPPDescriptors(conn, pending, credits, stop)
	defer func() {
		close(stop)
		conn.SetReadDeadline(time.Now())
		// Join the reader before the owner closes the socket and mapping.
		for range pending {
		}
	}()
	result := make(chan error, 1)
	rows := make([]Event, ringSlots*ringRows)
	var counters [ringSlots * ringRows][2]uint64
	var group [ringSlots]vppDescriptor
	var seq uint32
	var dpiVersion byte
	unacked := 0
	for d := range pending {
		var counts vppCounts
		n, total := 0, 0
		invalid := false
		for {
			seq++
			data, err := ringFrame(mem, d.ack[:], seq)
			if err != nil || d.size != len(d.ack) {
				c.vppFailure("descriptor", worker, seq, d.started, errRow)
				invalid = true
				break
			}
			if len(mem) == dpiRingSize {
				if dpiVersion != 0 && dpiVersion != data[0] {
					c.vppFailure("version", worker, seq, d.started, errRow)
					invalid = true
					break
				}
				dpiVersion = data[0]
			}
			var frame vppCounts
			events, err := decodeVPPFrame(rows[total:], counters[total:], data, d.started.UnixMilli(), &frame)
			if err != nil || worker != int(events[0].worker) || !c.AuditReady() {
				c.vppFailure("decode-or-readiness", worker, seq, d.started, errRow)
				invalid = true
				break
			}
			d.rows = len(events)
			group[n] = d
			n++
			total += len(events)
			counts.hasWorker = true
			counts.lan += frame.lan
			counts.denied += frame.denied
			if n == ringSlots || len(pending) == 0 {
				break
			}
			d = <-pending // only this goroutine consumes the channel
		}
		if n == 0 {
			return
		}
		// Commit the valid prefix even if the following descriptor failed.
		if err := out.commit(ctx, c, rows[:total], result); err != nil {
			c.vppFailure("commit", worker, seq, group[0].started, err)
			return
		}
		c.recordVPP(rows[:total], counts)
		c.audit.ringFrames.Add(uint64(n))
		c.audit.ringRows.Add(uint64(total))
		for i := range n {
			item := &group[i]
			if unacked == 0 {
				written, err := conn.Write(item.ack[:])
				if err == nil && written == len(item.ack) {
					<-credits
					c.times.ack.record(item.started, item.rows)
					continue
				}
				if err == nil {
					err = io.ErrShortWrite
				}
				c.vppFailure("ack", worker, binary.BigEndian.Uint32(item.ack[:]), item.started, err)
				// Never ACK past a failed write. A peer can close only its
				// read end. Drain the sent prefix but bound that half-close.
				conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			}
			unacked++
		}
		if invalid || unacked == ringSlots {
			return
		}
	}
}

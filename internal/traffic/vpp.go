package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// VPP egress events are independent observations after the primary FORWARD
// hook and egress ACL. Never count them again as ingress packet attempts.
const vppRow = 48

func decodeVPP(b []byte, at int64) ([]Event, error) { return decodeVPPInto(nil, b, at) }
func decodeVPPInto(reuse []Event, b []byte, at int64) ([]Event, error) {
	return decodeVPPFrame(reuse, nil, b, at, nil)
}

type vppCounts struct {
	lan, denied uint64
	hasWorker   bool
}

// Keep the traceDigest wire representation, with one immutable backing
// store per frame instead of a separate heap object for every packet.
// The ticket is decoded separately even when two header tags are equal.
type vppTraces struct {
	text  strings.Builder
	last  [16]byte
	value string
}

func (t *vppTraces) digest(tag [16]byte, remaining int) string {
	if tag == t.last && t.value != "" {
		return t.value
	}
	var digest [32]byte
	if t.text.Len() == 0 {
		t.text.Grow(remaining * len(digest))
	}
	sum := sha256.Sum256(tag[:])
	hex.Encode(digest[:], sum[:16])
	offset := t.text.Len()
	t.text.Write(digest[:])
	t.last, t.value = tag, t.text.String()[offset:]
	return t.value
}

func decodeVPPFrame(reuse []Event, counters [][2]uint64, b []byte, at int64, counts *vppCounts) ([]Event, error) {
	if len(b) == 0 {
		return nil, errRow
	}
	version := b[0]
	width := vppRow
	switch version {
	case 1:
	case 2:
		width = 112
	case 3, 4:
		width = 128
	case 5, 6, 7:
		if version == 7 && !vppIdentityEnabled {
			return nil, errRow
		}
		width = 256
	default:
		return nil, errRow
	}
	if len(b)%width != 0 || len(b) > 256*width {
		return nil, errRow
	}
	events := reuse
	if cap(events) < len(b)/width {
		events = make([]Event, len(b)/width)
	} else {
		events = events[:len(b)/width]
	}
	// Own counters per event without two heap objects per packet.
	if len(counters) < len(events) {
		counters = make([][2]uint64, len(events))
	}
	var prevSrc, prevDst netip.Addr
	var srcText, dstText string
	var traces vppTraces
	var dpi vppL7Cache
	var rules [2]struct {
		wire [64]byte
		id   string
	}
	var frame vppCounts
	frame.hasWorker = version >= 2
	worker := b[7]
	for i := range events {
		r := b[i*width:][:width]
		verdict := r[6]
		direction := r[1]
		if r[7] != worker || r[0] != version || direction > 1 || r[2] != 4 && r[2] != 6 || version == 1 && (verdict != 0 || worker != 0) || verdict > 2 || worker > 32 {
			return nil, errRow
		}
		size, minLen := 4, 20
		if r[2] == 6 {
			size, minLen = 16, 40
		}
		be := binary.BigEndian
		length := uint64(be.Uint16(r[4:]))
		if length < uint64(minLen) {
			return nil, errRow
		}
		// Count validated bytes while they are hot. Never publish these
		// totals until the entire frame has been durably committed.
		frame.lan += uint64(direction)
		if verdict == 2 {
			frame.denied++
		}
		src, _ := netip.AddrFromSlice(r[8 : 8+size])
		dst, _ := netip.AddrFromSlice(r[24 : 24+size])
		if src != prevSrc {
			prevSrc, srcText = src, src.String()
		}
		if dst != prevDst {
			prevDst, dstText = dst, dst.String()
		}
		counters[i] = [2]uint64{length, 1}
		events[i] = Event{worker: worker, At: at, Kind: "vpp", Action: "egress", Direction: [2]string{"wan", "lan"}[direction], Protocol: r[3], Source: srcText, Destination: dstText, SourcePort: be.Uint16(r[40:]), DestinationPort: be.Uint16(r[42:]), Out: be.Uint32(r[44:]), Bytes: &counters[i][0], Packets: &counters[i][1]}
		if vppIdentityEnabled && version == 7 && size == 4 && !events[i].decodeVPPIdentity([12]byte(r[12:24])) {
			return nil, errRow
		}
		if version >= 3 && r[112] != 0 {
			tag := [16]byte(r[112:128])
			if (version == 4 || version == 6) && tag[0]>>4 == 10 {
				events[i].SetTicket(be.Uint32(tag[:4]))
				tag[0], tag[1] = r[2], r[3]
				size := uint16(length)
				if r[2] == 6 {
					size -= 40
				}
				be.PutUint16(tag[2:], size)
			}
			if tag[0] != r[2] || tag[1] != r[3] {
				return nil, errRow
			}
			events[i].Trace = traces.digest(tag, len(events)-i)
		}
		if version >= 5 {
			if err := dpi.decode(&events[i], verdict, (*[128]byte)(r[128:])); err != nil {
				return nil, err
			}
			if events[i].Action == "drop" {
				frame.denied++
			}
		}
		if version >= 2 {
			// Cache the validated wire name independently per result code.
			// Decisions still come from the ACL on every individual packet.
			wire := (*[64]byte)(r[48:112])
			if verdict == 0 {
				if *wire != ([64]byte{}) {
					return nil, errRow
				}
				continue
			}
			rule := &rules[verdict-1]
			if rule.id == "" || rule.wire != *wire {
				id := string(bytes.TrimRight(wire[:], "\x00"))
				if !exportRuleID.MatchString(id) && !(verdict == 2 && (id == "@default" || id == "@unsupported" || id == "@clock" || id == "@state")) {
					return nil, errRow
				}
				rule.wire, rule.id = *wire, id
			}
			events[i].Rule = rule.id
			if verdict == 2 {
				events[i].Action = "drop"
			}
		}
	}
	if counts != nil {
		*counts = frame
	}
	return events, nil
}

// ServeVPP is opt-in. Each ring has up to four frames outstanding.
// Failing an ACK ends publication on that connection, never its WAL fence.
func (c *Collector) ServeVPP(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("VPP audit requires private directory")
	}
	path := filepath.Join(dir, "vpp.sock")
	// A crashed process leaves its seqpacket pathname in a shared runtime
	// directory. Never unlink a live listener, symlink or ordinary file.
	if existing, e := os.Lstat(path); e == nil && existing.Mode()&os.ModeSocket != 0 {
		conn, probe := net.DialTimeout("unixpacket", path, 250*time.Millisecond)
		if probe == nil {
			conn.Close()
			return nil, errors.New("VPP audit already running")
		}
		if errors.Is(probe, syscall.ECONNREFUSED) {
			if err = os.Remove(path); err != nil {
				return nil, err
			}
		}
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var workers sync.WaitGroup
		frames, odd := newVPPQueue(), newVPPQueue()
		defer workers.Wait()
		slots := make(chan struct{}, vppMaxReaders)
		for {
			// Leave reconnects in the socket backlog while a retiring
			// worker is releasing its final ACK and ring mapping.
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			conn, e := l.AcceptUnix()
			if e != nil {
				<-slots
				return
			}
			workers.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				// Stop idle reads immediately. Keep the final ACK writable
				// past VPP's 80 x 100 ms receive budget during a slow sync.
				stop := context.AfterFunc(ctx, func() {
					conn.SetReadDeadline(time.Now())
					conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				})
				defer stop()
				c.receiveVPP(context.WithoutCancel(ctx), conn, frames, odd)
			})
		}
	}()
	return sync.OnceFunc(func() { cancel(); l.Close(); <-done }), nil
}

const ringSlots = 4
const ringRows = 256
const ringSlot = ringRows * 128
const ringSize = ringSlots * ringSlot
const dpiRingSize = ringSlots * ringRows * 256

func vppRingSize(hello []byte) int {
	if len(hello) != 8 || hello[7] > 32 {
		return 0
	}
	switch string(hello[:7]) {
	case "GFWring":
		return ringSize
	case "GFWdpi1":
		return dpiRingSize
	}
	return 0
}

// Descriptors are big endian (sequence, byte length). Sequence zero
// and wrap are forbidden. Never interpret a ring descriptor as legacy rows.
func ringFrame(mem, desc []byte, seq uint32) ([]byte, error) {
	if len(desc) != 8 || seq == 0 || binary.BigEndian.Uint32(desc) != seq {
		return nil, errRow
	}
	// Only the negotiated, sealed mapping determines the row size. The
	// producer must not be able to reinterpret an extended row as two rows.
	width, first := uint32(128), byte(3)
	switch len(mem) {
	case ringSize:
	case dpiRingSize:
		width, first = 256, 5
	default:
		return nil, errRow
	}
	slot := ringRows * width
	size := binary.BigEndian.Uint32(desc[4:])
	if size == 0 || size > slot || size%width != 0 {
		return nil, errRow
	}
	off := ((seq - 1) % ringSlots) * slot
	if mem[off] != first && mem[off] != first+1 && !(vppIdentityEnabled && first == 5 && mem[off] == 7) {
		return nil, errRow
	}
	return mem[off : off+size], nil
}

func (c *Collector) vppFailure(stage string, worker int, seq uint32, started time.Time, err error) {
	// Record isolated failures and sample repeated ones. Never log the frame.
	if n := c.audit.vppErrors.Add(1); n <= 4 || n&(n-1) == 0 {
		slog.Error("VPP audit frame failed", "stage", stage, "worker", worker, "seq", seq, "elapsed_ms", time.Since(started).Milliseconds(), "error", err, "total", n)
	}
}

// All rows of a descriptor belong to the same worker. Keep each socket
// ordered and give the two dedicated RX paths independent fences.
func (c *Collector) vppOutput(worker int, frames, odd *vppQueue) *vppQueue {
	if set := c.lanes.Load(); set != nil && set.alternate != nil && worker%2 == 1 {
		return odd
	}
	return frames
}

func (c *Collector) receiveVPP(ctx context.Context, conn *net.UnixConn, frames, odd *vppQueue) {
	result := make(chan error, 1)
	worker := -1
	buf := make([]byte, ringSlot+1)
	ack := []byte{1}
	var reuse []Event
	var counters [ringRows][2]uint64
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		started := time.Now()
		data := buf[:n]
		if size := vppRingSize(data); worker < 0 && size != 0 {
			worker = int(data[7])
			mem, release, err := offerRing(conn, size)
			if err != nil {
				c.vppFailure("offer", worker, 0, started, err)
				return
			}
			defer release()
			c.receiveVPPRing(ctx, conn, mem, worker, c.vppOutput(worker, frames, odd))
			return
		}
		// Extended rows always require an explicit GFWdpi1 negotiation.
		if len(data) > 0 && data[0] >= 5 {
			c.vppFailure("handshake", worker, 0, started, errRow)
			return
		}
		var counts vppCounts
		events, err := decodeVPPFrame(reuse, counters[:], data, started.UnixMilli(), &counts)
		if err != nil || !c.AuditReady() || worker >= 0 && worker != int(events[0].worker) {
			c.vppFailure("decode-or-readiness", worker, 0, started, errRow)
			return
		}
		worker = int(events[0].worker)
		if err := c.vppOutput(worker, frames, odd).commit(ctx, c, events, result); err != nil {
			c.vppFailure("commit", worker, 0, started, err)
			return
		}
		c.recordVPP(events, counts)
		reuse = events
		if n, err := conn.Write(ack); err != nil || n != len(ack) {
			c.vppFailure("ack", worker, 0, started, err)
			return
		}
		c.times.ack.record(started, len(events))
	}
}

func (c *Collector) recordVPP(events []Event, counts vppCounts) {
	// The decoder requires a single worker per frame. Publish the exact
	// totals after its durable commit without copying or atomically counting
	// each Event on cache lines shared by all the VPP connections.
	lan, denied := counts.lan, counts.denied
	total := uint64(len(events))
	if denied > 0 {
		c.audit.vppDenied.Add(denied)
	}
	if denied < total {
		c.audit.vppCommitted.Add(total - denied)
	}
	if counts.hasWorker {
		worker := events[0].worker
		if lan > 0 {
			c.audit.lan[worker].Add(lan)
		}
		if denied > 0 {
			c.audit.denied[worker].Add(denied)
		}
		c.audit.workers[worker].Add(total)
	}
}

func (c *Collector) prepareVPP(batch []Event) {
	end := c.audit.vppSerial.Add(uint64(len(batch)))
	start := end - uint64(len(batch))
	// One immutable backing store for all IDs in this WAL batch. Only the
	// reservation is shared between writers, not the scratch space.
	var ids strings.Builder
	var digits [20]byte
	ids.Grow(len(batch) * (len(c.run) + len("-v-") + len(strconv.AppendUint(digits[:0], end, 10))))
	for i := range batch {
		e := &batch[i]
		e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
		off := ids.Len()
		ids.WriteString(c.run)
		ids.WriteString("-v-")
		ids.Write(strconv.AppendUint(digits[:0], start+uint64(i)+1, 10))
		e.EventID = ids.String()[off:]
	}
}

type vppFrame struct {
	events []Event
	result chan<- error
}

const vppMaxReaders = 33 // main thread and up to 32 packet workers

// One writer per WAL. An idle lane commits on the receiving goroutine
// without a scheduler handoff. When the lane is busy a waiting reader
// takes over the next batch; all peers wait for their own commit result.
type vppQueue struct {
	frames chan vppFrame
	writer chan struct{}
}

func newVPPQueue() *vppQueue {
	return &vppQueue{frames: make(chan vppFrame, vppMaxReaders), writer: make(chan struct{}, 1)}
}

func (q *vppQueue) commit(ctx context.Context, c *Collector, events []Event, result chan error) error {
	// With no queued peers we own the WAL and can return the synchronous
	// commit result directly, avoiding two local channel round trips.
	select {
	case q.writer <- struct{}{}:
		if len(q.frames) == 0 {
			err := c.persistVPP(ctx, events)
			<-q.writer
			return err
		}
		<-q.writer
	default:
	}
	q.frames <- vppFrame{events: events, result: result}
	select {
	case err := <-result:
		return err
	case q.writer <- struct{}{}:
		// The preceding writer may already have included this reader.
		// Only this reader consumes its result; do not start an unrelated
		// sync before returning an already completed acknowledgement.
		if len(result) == 0 {
			c.writeVPP(ctx, q.frames)
		}
		<-q.writer
		return <-result
	}
}

// Only the queue owner reads frames. Its own request is already in this
// snapshot. Never wait for new work or release the owner ahead of commit.
func (c *Collector) writeVPP(ctx context.Context, frames <-chan vppFrame) {
	n := len(frames)
	if n == 1 {
		f := <-frames
		f.result <- c.persistVPP(ctx, f.events)
		return
	}
	var group [vppMaxReaders]vppFrame
	total := 0
	for i := range n {
		group[i] = <-frames
		total += len(group[i].events)
	}
	batch := make([]Event, 0, total)
	for _, f := range group[:n] {
		batch = append(batch, f.events...)
	}
	err := c.persistVPP(ctx, batch)
	for _, f := range group[:n] {
		f.result <- err
	}
}

func (c *Collector) persistVPP(ctx context.Context, batch []Event) error {
	if len(batch) == 0 {
		return errAwaitExport
	}
	c.prepareVPP(batch)
	if !c.AuditReady() {
		return errAwaitExport
	}
	writer := c
	if set := c.lanes.Load(); set != nil {
		writer = set.egress
		if set.alternate != nil && batch[0].worker%2 == 1 {
			writer = set.alternate
		}
	}
	if writer == nil {
		return errAwaitExport
	}
	return writer.appendBatch(ctx, batch, true)
}

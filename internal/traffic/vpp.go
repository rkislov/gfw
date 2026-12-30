package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// VPP egress events are independent observations after the primary FORWARD
// hook and egress ACL. Never count them again as ingress packet attempts.
const vppRow = 48

func decodeVPP(b []byte, at int64) ([]Event, error) { return decodeVPPInto(nil, b, at) }
func decodeVPPInto(reuse []Event, b []byte, at int64) ([]Event, error) {
	width := vppRow
	if len(b) > 0 && b[0] == 2 {
		width = 112
	} else if len(b) > 0 && (b[0] == 3 || b[0] == 4) {
		width = 128
	}
	if len(b) == 0 || len(b)%width != 0 || len(b) > 256*width {
		return nil, errRow
	}
	events := reuse
	if cap(events) < len(b)/width {
		events = make([]Event, len(b)/width)
	} else {
		events = events[:len(b)/width]
	}
	for i := range events {
		r := b[i*width:][:width]
		if r[7] != b[7] || r[0] != b[0] || (r[0] != 1 && r[0] != 2 && r[0] != 3 && r[0] != 4) || r[1] > 1 || r[2] != 4 && r[2] != 6 || r[0] == 1 && (r[6] != 0 || r[7] != 0) || r[6] > 2 || r[7] > 32 {
			return nil, errRow
		}
		size, minLen := 4, 20
		if r[2] == 6 {
			size, minLen = 16, 40
		}
		be := binary.BigEndian
		length, one := uint64(be.Uint16(r[4:])), uint64(1)
		if length < uint64(minLen) {
			return nil, errRow
		}
		src, _ := netip.AddrFromSlice(r[8 : 8+size])
		dst, _ := netip.AddrFromSlice(r[24 : 24+size])
		events[i] = Event{worker: r[7], At: at, Kind: "vpp", Action: "egress", Direction: [2]string{"wan", "lan"}[r[1]], Protocol: r[3], Source: src.String(), Destination: dst.String(), SourcePort: be.Uint16(r[40:]), DestinationPort: be.Uint16(r[42:]), Out: be.Uint32(r[44:]), Bytes: &length, Packets: &one}
		if r[0] >= 3 && r[112] != 0 {
			tag := [16]byte(r[112:128])
			if r[0] == 4 && tag[0]>>4 == 10 {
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
			events[i].Trace = traceDigest(tag[:])
		}
		if r[0] >= 2 {
			id := string(bytes.TrimRight(r[48:112], "\x00"))
			if r[6] == 0 && id != "" || r[6] != 0 && !exportRuleID.MatchString(id) && !(r[6] == 2 && (id == "@default" || id == "@unsupported" || id == "@clock" || id == "@state")) {
				return nil, errRow
			}
			events[i].Rule = id
			if r[6] == 2 {
				events[i].Action = "drop"
			}
		}
	}
	return events, nil
}

// ServeVPP is opt-in. Each VPP thread has at most one frame
// outstanding. A lost ACK closes the connection and cannot release a later frame.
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
		frames := make(chan vppFrame, 33)
		drained := make(chan struct{})
		go func() { defer close(drained); c.writeVPP(ctx, frames) }()
		defer func() { workers.Wait(); close(frames); <-drained }()
		slots := make(chan struct{}, 33) // main thread and up to 32 packet workers
		for {
			conn, e := l.AcceptUnix()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				workers.Go(func() {
					defer func() { <-slots }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					c.receiveVPP(ctx, conn, frames)
				})
			default:
				c.audit.vppErrors.Add(1)
				conn.Close()
			}
		}
	}()
	return sync.OnceFunc(func() { cancel(); l.Close(); <-done }), nil
}

const ringSlot = 256 * 128
const ringSize = 4 * ringSlot

// Descriptors are big endian (sequence, byte length). Sequence zero
// and wrap are forbidden. Never interpret a ring descriptor as legacy rows.
func ringFrame(mem, desc []byte, seq uint32) ([]byte, error) {
	if len(mem) != ringSize || len(desc) != 8 || seq == 0 || binary.BigEndian.Uint32(desc) != seq {
		return nil, errRow
	}
	size := binary.BigEndian.Uint32(desc[4:])
	if size == 0 || size > ringSlot || size%128 != 0 {
		return nil, errRow
	}
	off := ((seq - 1) % 4) * ringSlot
	if mem[off] != 3 && mem[off] != 4 {
		return nil, errRow
	}
	return mem[off : off+size], nil
}

func (c *Collector) receiveVPP(ctx context.Context, conn *net.UnixConn, frames chan<- vppFrame) {
	result := make(chan error, 1)
	worker := -1
	buf := make([]byte, ringSlot+1)
	var mem []byte
	var seq uint32
	ack := []byte{1}
	var reuse []Event
	failure := func(stage string, started time.Time, err error) {
		// Record isolated failures and sample repeated ones. Never log the frame.
		if n := c.audit.vppErrors.Add(1); n <= 4 || n&(n-1) == 0 {
			slog.Error("VPP audit frame failed", "stage", stage, "worker", worker, "seq", seq, "elapsed_ms", time.Since(started).Milliseconds(), "error", err, "total", n)
		}
	}
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		started := time.Now()
		data := buf[:n]
		if worker < 0 && n == 8 && string(data[:7]) == "GFWring" && data[7] <= 32 {
			worker = int(data[7])
			var release func()
			mem, release, err = offerRing(conn)
			if err != nil {
				failure("offer", started, err)
				return
			}
			defer release()
			continue
		}
		if mem != nil {
			seq++
			data, err = ringFrame(mem, data, seq)
			if err != nil {
				failure("descriptor", started, err)
				return
			}
			ack = buf[:8]
		}
		events, err := decodeVPPInto(reuse, data, time.Now().UnixMilli())
		if err != nil || !c.AuditReady() || worker >= 0 && worker != int(events[0].worker) {
			failure("decode-or-readiness", started, err)
			return
		}
		worker = int(events[0].worker)
		// A worker cannot publish its next frame until this commit finishes.
		frames <- vppFrame{events: events, result: result}
		if err := <-result; err != nil {
			failure("commit", started, err)
			return
		}
		for _, e := range events {
			if e.Action == "drop" {
				c.audit.vppDenied.Add(1)
			} else {
				c.audit.vppCommitted.Add(1)
			}
			if data[0] >= 2 {
				if e.Direction == "lan" {
					c.audit.lan[e.worker].Add(1)
				}
				if e.Action == "drop" {
					c.audit.denied[e.worker].Add(1)
				}
				c.audit.workers[e.worker].Add(1)
			}
		}
		if mem != nil {
			c.audit.ringFrames.Add(1)
			c.audit.ringRows.Add(uint64(len(events)))
		}
		// The writer has acknowledged this frame and holds no live row references.
		reuse = events
		if n, err := conn.Write(ack); err != nil || n != len(ack) {
			failure("ack", started, err)
			return
		}
	}
}

type vppFrame struct {
	events []Event
	result chan<- error
}

// Coalesce only frames already waiting behind a disk sync. No latency timer,
// no asynchronous ACK and no reordering within a worker's socket.
func (c *Collector) writeVPP(ctx context.Context, frames <-chan vppFrame) {
	for first := range frames {
		group := [33]vppFrame{first}
		n, total := 1, len(first.events)
		for n < len(group) && len(frames) > 0 {
			group[n] = <-frames
			total += len(group[n].events)
			n++
		}
		batch := first.events
		if n > 1 {
			batch = make([]Event, 0, total)
			for _, f := range group[:n] {
				batch = append(batch, f.events...)
			}
		}
		start := c.audit.vppSerial.Add(uint64(total)) - uint64(total)
		for i := range batch {
			e := &batch[i]
			e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
			e.EventID = c.run + "-v-" + strconv.FormatUint(start+uint64(i)+1, 10)
		}
		err := errAwaitExport
		if c.AuditReady() {
			err = c.appendBatch(ctx, batch, true)
		}
		for _, f := range group[:n] {
			f.result <- err
		}
	}
}

package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// VPP egress events are independent observations after the primary FORWARD
// hook and egress ACL. Never count them again as ingress packet attempts.
const vppRow = 48

func decodeVPP(b []byte, at int64) ([]Event, error) {
	width := vppRow
	if len(b) > 0 && b[0] == 2 {
		width = 112
	}
	if len(b) == 0 || len(b)%width != 0 || len(b) > 256*width {
		return nil, errRow
	}
	events := make([]Event, len(b)/width)
	for i := range events {
		r := b[i*width:][:width]
		if r[0] != b[0] || (r[0] != 1 && r[0] != 2) || r[1] > 1 || r[2] != 4 && r[2] != 6 || r[0] == 1 && (r[6] != 0 || r[7] != 0) || r[6] > 2 || r[7] > 32 {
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
		events[i] = Event{At: at, Kind: "vpp", Action: "egress", Direction: [2]string{"wan", "lan"}[r[1]], Protocol: r[3], Source: src.String(), Destination: dst.String(), SourcePort: be.Uint16(r[40:]), DestinationPort: be.Uint16(r[42:]), Out: be.Uint32(r[44:]), Bytes: &length, Packets: &one}
		if r[0] == 2 {
			id := string(bytes.TrimRight(r[48:], "\x00"))
			if r[6] == 0 && id != "" || r[6] != 0 && !exportRuleID.MatchString(id) && !(r[6] == 2 && (id == "@default" || id == "@unsupported")) {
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
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var workers sync.WaitGroup
		defer workers.Wait()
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
					c.receiveVPP(ctx, conn)
				})
			default:
				c.audit.vppErrors.Add(1)
				conn.Close()
			}
		}
	}()
	return sync.OnceFunc(func() { cancel(); l.Close(); <-done }), nil
}

func (c *Collector) receiveVPP(ctx context.Context, conn *net.UnixConn) {
	buf := make([]byte, 256*112+1)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		events, err := decodeVPP(buf[:n], time.Now().UnixMilli())
		if err != nil || !c.AuditReady() {
			c.audit.vppErrors.Add(1)
			return
		}
		for i := range events {
			e := &events[i]
			e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
			e.EventID = c.run + "-v-" + strconv.FormatUint(c.audit.vppSerial.Add(1), 10)
		}
		if c.appendBatch(ctx, events, true) != nil {
			c.audit.vppErrors.Add(1)
			return
		}
		for i, e := range events {
			if e.Action == "drop" {
				c.audit.vppDenied.Add(1)
			} else {
				c.audit.vppCommitted.Add(1)
			}
			if buf[0] == 2 {
				c.audit.workers[buf[i*112+7]].Add(1)
			}
		}
		if _, err = conn.Write([]byte{1}); err != nil {
			c.audit.vppErrors.Add(1)
			return
		}
	}
}

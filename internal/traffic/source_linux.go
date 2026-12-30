//go:build linux

package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	conntrackSubsystem = 1
	nflogSubsystem     = 4
)

func (c *Collector) startSources(ctx context.Context) {
	c.sources.Add(2)
	go c.source(ctx, false)
	go c.source(ctx, true)
}

func (c *Collector) source(ctx context.Context, logging bool) {
	defer c.sources.Done()
	for ctx.Err() == nil {
		if err := c.receive(ctx, logging); err != nil && ctx.Err() == nil {
			if logging {
				c.note(nflogIssue, err)
			} else {
				c.note(conntrackIssue, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (c *Collector) receive(ctx context.Context, logging bool) error {
	fd := -1
	h := c.handoff
	var logSeq uint32
	var seenSeq bool
	if h != nil {
		if logging {
			fd, h.Log = h.Log, -1
			logSeq, seenSeq = h.LogSeq, h.Seen
		} else {
			fd, h.CT = h.CT, -1
		}
	}
	inherited := fd >= 0
	var err error
	if !inherited {
		fd, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
		if err != nil {
			return err
		}
	}
	bound := false
	defer func() {
		if bound && ctx.Err() != nil && h != nil && h.saving.Load() {
			if logging {
				h.Log, h.LogSeq, h.Seen = fd, logSeq, seenSeq
			} else {
				h.CT = fd
			}
			return
		}
		unix.Close(fd)
	}()
	timeout := unix.Timeval{Sec: 1}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return err
	}
	if !inherited {
		const burst = 64 << 20
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, burst) != nil {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, burst)
		}
	}
	loss := &c.conntrackLoss
	if logging {
		loss = &c.nflogLoss
	}
	reportLoss := func(n uint64) { loss.Add(n); c.lost.Add(n) }
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if !logging {
		sa.Groups = 7
	}
	if !inherited {
		err = unix.Bind(fd, sa)
	}
	if err != nil {
		return err
	}
	var early [][]byte
	if logging {
		withConntrack := true
		if inherited {
			withConntrack = h.WithCT
		} else {
			err = bindLog(fd, withConntrack, &early)
		}
		if errors.Is(err, unix.EOPNOTSUPP) {
			withConntrack = false
			err = bindLog(fd, withConntrack, &early)
		}
		if err != nil {
			return fmt.Errorf("NFLOG: %w", err)
		}
		if h != nil {
			h.WithCT = withConntrack
		}
		c.nflogConntrack.Store(withConntrack)
		c.note(nflogIssue, nil)
		c.nflog.Store(true)
		defer c.nflog.Store(false)
		defer c.nflogConntrack.Store(false)
	} else {
		c.note(conntrackIssue, nil)
		c.conntrack.Store(true)
		defer c.conntrack.Store(false)
	}
	if h != nil {
		if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 25000}); err != nil {
			return err
		}
	}
	buffer := make([]byte, 256<<10)
	bound = true
	// A dump can span exec. Keep its sequence and budget so remaining
	// responses are not interpreted as new conntrack notifications.
	var dump snapshotState
	if !logging && h != nil {
		if inherited {
			dump = h.Snapshot
		}
		defer func() { h.Snapshot = dump }()
	}
	for ctx.Err() == nil || len(early) > 0 {
		now := time.Now()
		if !logging && !now.Before(dump.Next) {
			if dump.Pending {
				c.incompleteSnapshots.Add(1)
			}
			dump.Seq++
			dump.Count = 0
			dump.Last, dump.Next = now, now.Add(5*time.Minute)
			dump.Pending = requestSnapshot(fd, dump.Seq) == nil
			if !dump.Pending {
				c.incompleteSnapshots.Add(1)
			}
		}
		var n, flags int
		var addr unix.Sockaddr
		var e error
		if len(early) > 0 {
			n = copy(buffer, early[0])
			early[0] = nil
			early = early[1:]
			addr = &unix.SockaddrNetlink{}
		} else {
			n, _, flags, addr, e = unix.Recvmsg(fd, buffer, nil, 0)
		}
		if errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EINTR) {
			continue
		}
		if errors.Is(e, unix.ENOBUFS) || flags&unix.MSG_TRUNC != 0 {
			reportLoss(1)
			seenSeq = false
			if !logging {
				dump.Next = dump.Last.Add(30 * time.Second)
			}
			continue
		}
		if e != nil {
			return e
		}
		if sender, ok := addr.(*unix.SockaddrNetlink); !ok || sender.Pid != 0 {
			continue
		}
		messages, e := syscall.ParseNetlinkMessage(buffer[:n])
		if e != nil {
			reportLoss(1)
			continue
		}
		for _, m := range messages {
			snapshot := !logging && dump.Pending && m.Header.Seq == dump.Seq
			if snapshot && (m.Header.Type == unix.NLMSG_DONE || m.Header.Type == unix.NLMSG_ERROR) {
				if dump.Count > snapshotLimit || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 ||
					m.Header.Type == unix.NLMSG_ERROR || len(m.Data) >= 4 && binary.NativeEndian.Uint32(m.Data) != 0 {
					c.incompleteSnapshots.Add(1)
				}
				dump.Pending = false
				continue
			}
			if len(m.Data) < 4 {
				continue
			}
			subsystem := m.Header.Type >> 8
			attrs := attributes(m.Data[4:])
			at := time.Now().UnixMilli()
			if logging && subsystem == nflogSubsystem && m.Header.Type&255 == 0 {
				if seq := attrs[12]; len(seq) == 4 {
					current := binary.BigEndian.Uint32(seq)
					if seenSeq && current != logSeq+1 {
						reportLoss(uint64(current - logSeq - 1))
					}
					seenSeq, logSeq = true, current
				}
				if event, ok := c.parseLog(attrs, at); ok {
					if (c.AuditReady() || h != nil) && (event.Direction == "forward" || event.Direction == "reply" || event.Direction == "nat") {
						event.Trace = HeaderTrace(attrs[9])
						event.SetKernelStamp(attrs[3])
						if event.Direction != "nat" {
							event.SetTicket(u32(attrs[2]))
						} // NFULA_MARK
						// Compare the tuple at FORWARD, including DNAT. The separate
						// NAT record and conntrack ID retain the original addresses.
						if event.Direction == "forward" {
							var wire Event
							packetTuple(&wire, attrs[9])
							if wire.Source != "" {
								event.Source, event.SourcePort, event.Destination, event.DestinationPort, event.Protocol = wire.Source, wire.SourcePort, wire.Destination, wire.DestinationPort, wire.Protocol
							}
						}
					}
					c.enqueue(event)
				} else {
					c.nflogInvalid.Add(1)
				}
			} else if !logging && subsystem == conntrackSubsystem {
				kind := "update"
				switch {
				case snapshot:
					dump.Count++
					if dump.Count > snapshotLimit {
						continue
					}
					kind = "snapshot"
				case m.Header.Seq != 0:
					continue
				case m.Header.Type&255 == nl.IPCTNL_MSG_CT_NEW:
					if m.Header.Flags&(unix.NLM_F_CREATE|unix.NLM_F_EXCL) != 0 {
						kind = "new"
					}
				case m.Header.Type&255 == nl.IPCTNL_MSG_CT_DELETE:
					kind = "destroy"
				default:
					continue
				}
				event := Event{At: at, Kind: kind}
				if c.fillConntrack(&event, attrs) {
					c.enqueue(event)
				}
			}
		}
	}
	return nil
}

type snapshotState struct {
	Seq        uint32
	Count      int
	Pending    bool
	Last, Next time.Time
}

const snapshotLimit = 1024

func requestSnapshot(fd int, sequence uint32) error {
	request := make([]byte, 20)
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:], conntrackSubsystem<<8|nl.IPCTNL_MSG_CT_GET)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:], sequence)
	return unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func logBindRequest(withConntrack bool) []byte {
	// NFULA_CFG_NLBUFSIZ, TIMEOUT (centiseconds) and QTHRESH are big-endian.
	// Flush small bursts promptly, amortize recvmsg during sustained logging.
	be32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	mode := []byte{0, 0, 0, 128, 2, 0}
	flags := []byte{0, 1} // Instance sequence.
	if withConntrack {
		flags[1] |= 4
	}
	request := make([]byte, 20)
	binary.NativeEndian.PutUint16(request[4:], nflogSubsystem<<8|1)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(request[8:], 1)
	binary.BigEndian.PutUint16(request[18:], Group)
	for _, attr := range []struct {
		kind uint16
		data []byte
	}{{1, []byte{1}}, {2, mode}, {3, be32(16 << 10)}, {4, be32(5)}, {5, be32(32)}, {6, flags}} {
		size := 4 + len(attr.data)
		record := make([]byte, (size+3)&^3)
		binary.NativeEndian.PutUint16(record, uint16(size))
		binary.NativeEndian.PutUint16(record[2:], attr.kind)
		copy(record[4:], attr.data)
		request = append(request, record...)
	}
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	return request
}

func bindLog(fd int, withConntrack bool, early *[][]byte) error {
	if err := unix.Sendto(fd, logBindRequest(withConntrack), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	// Events can arrive before the subscription ACK when rules already exist.
	buffer := make([]byte, 256<<10)
	total := 0
	for {
		n, _, flags, addr, err := unix.Recvmsg(fd, buffer, nil, 0)
		if flags&unix.MSG_TRUNC != 0 {
			return unix.ENOBUFS
		}
		if err != nil {
			return err
		}
		if sender, ok := addr.(*unix.SockaddrNetlink); !ok || sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return err
		}
		saved := false
		for _, m := range messages {
			if !saved && m.Header.Type == nflogSubsystem<<8 {
				total += n
				if total > 32<<20 {
					return unix.ENOBUFS
				}
				*early = append(*early, append([]byte(nil), buffer[:n]...))
				saved = true
			}
			if m.Header.Seq == 1 && m.Header.Type == unix.NLMSG_ERROR && len(m.Data) >= 4 {
				errno := int32(binary.NativeEndian.Uint32(m.Data))
				if errno == 0 {
					return nil
				}
				return syscall.Errno(-errno)
			}
		}
	}
}

// Only attributes up to CTA_ZONE and NFULA_CT_INFO are consumed. Ignore unknown
// attributes, including future extensions, without allocating per-message maps.
const nfLogCTInfo = 19 // NFULA_CT_INFO

type attrSet [max(nl.CTA_ZONE, nfLogCTInfo) + 1][]byte

func attributes(b []byte) (out attrSet) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		if key := binary.NativeEndian.Uint16(b[2:]) & 0x3fff; int(key) < len(out) {
			out[key] = b[4:n:n]
		}
		padded := (n + 3) &^ 3
		if padded > len(b) {
			break
		}
		b = b[padded:]
	}
	return out
}

func addrString(b []byte) string {
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return ""
	}
	return ip.String()
}

func u16(b []byte) uint16 {
	if len(b) != 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}
func u32(b []byte) uint32 {
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
func counter(b []byte) *uint64 {
	if len(b) != 8 {
		return nil
	}
	n := binary.BigEndian.Uint64(b)
	return &n
}

func tuple(b []byte) (src, dst string, sport, dport uint16, proto uint8) {
	t := attributes(b)
	a, p := attributes(t[1]), attributes(t[2])
	src, dst = addrString(a[1]), addrString(a[2])
	if src == "" {
		src, dst = addrString(a[3]), addrString(a[4])
	}
	if len(p[1]) == 1 {
		proto = p[1][0]
	}
	return src, dst, u16(p[2]), u16(p[3]), proto
}

func (c *Collector) fillConntrack(e *Event, a attrSet) bool {
	e.Source, e.Destination, e.SourcePort, e.DestinationPort, e.Protocol = tuple(a[nl.CTA_TUPLE_ORIG])
	if e.Source == "" || e.Destination == "" {
		return false
	}
	e.ReplySource, e.ReplyDestination, e.ReplySourcePort, e.ReplyDestinationPort, _ = tuple(a[nl.CTA_TUPLE_REPLY])
	e.Zone = u16(a[nl.CTA_ZONE])
	e.NAT = u32(a[nl.CTA_STATUS])&(1<<4|1<<5) != 0
	orig, reply := attributes(a[nl.CTA_COUNTERS_ORIG]), attributes(a[nl.CTA_COUNTERS_REPLY])
	e.Packets, e.Bytes, e.ReplyPackets, e.ReplyBytes = counter(orig[1]), counter(orig[2]), counter(reply[1]), counter(reply[2])
	if id := a[nl.CTA_ID]; len(id) == 4 {
		// Preserve the historical flow ID byte for byte without fmt's
		// interface boxing on every NFLOG and conntrack record.
		var scratch [256]byte
		buf := scratch[:0]
		for _, v := range []string{c.device, c.boot, c.namespace} {
			buf = append(append(buf, v...), '/')
		}
		buf = strconv.AppendUint(buf, uint64(e.Zone), 10)
		buf = hex.AppendEncode(append(buf, '/'), id)
		for _, v := range []string{e.Source, e.Destination} {
			buf = append(append(buf, '/'), v...)
		}
		for _, v := range []uint64{uint64(e.SourcePort), uint64(e.DestinationPort), uint64(e.Protocol)} {
			buf = strconv.AppendUint(append(buf, '/'), v, 10)
		}
		sum := sha256.Sum256(buf)
		e.FlowID = hex.EncodeToString(sum[:16])
	}
	return true
}

func (c *Collector) parseLog(a attrSet, at int64) (Event, bool) {
	if len(a[10]) > 160 {
		return Event{}, false
	}
	var p [5]string
	rest := strings.TrimRight(string(a[10]), "\x00")
	for i := range 4 {
		var ok bool
		p[i], rest, ok = strings.Cut(rest, ":")
		if !ok {
			return Event{}, false
		}
	}
	p[4] = rest
	if strings.Contains(rest, ":") || p[0] != "gfw" || p[4] == "" || len(p[4]) > 80 {
		return Event{}, false
	}
	local := (p[2] == "input" || p[2] == "output") && p[3] == "observed" && p[4] == "@local"
	reply := p[3] == "reply" && p[2] == "forward"
	if reply {
		p[3] = "accept"
	}
	session := p[3] == "session" && p[2] != "nat"
	if session {
		p[3] = "accept"
	}
	if p[2] == "nat" {
		id, found := strings.CutPrefix(p[4], "@nat-")
		if !found || len(id) > 64 || !exportRuleID.MatchString(id) ||
			(p[3] != "snat" && p[3] != "dnat" && p[3] != "masquerade") {
			return Event{}, false
		}
	} else if (p[2] != "input" && p[2] != "output" && p[2] != "forward") || (!local && p[3] != "accept" && p[3] != "drop" && p[3] != "reject") {
		return Event{}, false
	}
	rev, err := strconv.ParseInt(p[1], 10, 64)
	if err != nil || rev < 0 {
		return Event{}, false
	}
	e := Event{sessionStart: session, At: at, Kind: "rule", Revision: rev, Direction: p[2], Action: p[3], Rule: p[4], In: u32(a[4]), Out: u32(a[5])}
	if stamp := a[3]; len(stamp) == 16 {
		e.At = int64(binary.BigEndian.Uint64(stamp))*1000 + int64(binary.BigEndian.Uint64(stamp[8:]))/1000
	}
	if local {
		packetTuple(&e, a[9])
		if e.Source == "" {
			return Event{}, false
		}
		if conn, ok := c.ConnectionAttributes(a[18]); ok {
			e.FlowID, e.Zone = conn.FlowID, conn.Zone
		}
		e.Trace = HeaderTrace(a[9])
		e.SetKernelStamp(a[3])
		one := uint64(1)
		e.Packets = &one
		return e, true
	}
	if len(a[18]) == 0 || !c.fillConntrack(&e, attributes(a[18])) {
		packetTuple(&e, a[9])
	}
	// A denied return packet does not carry the "reply" accept prefix.
	// Preserve the verdict and use the same conntrack direction as NFQUEUE.
	if info := u32(a[nfLogCTInfo]); p[2] == "forward" && (info == 3 || info == 4) {
		reply = true
	}
	if reply {
		// NFLOG carries conntrack in the original direction even for a reply.
		// Use the packet at this hook for display. FlowID still identifies the
		// original connection and its independent NAT event.
		e.Direction = "reply"
		var wire Event
		packetTuple(&wire, a[9])
		if wire.Source != "" {
			e.Source, e.SourcePort, e.Destination, e.DestinationPort, e.Protocol = wire.Source, wire.SourcePort, wire.Destination, wire.DestinationPort, wire.Protocol
		} else if e.ReplySource != "" {
			e.Source, e.SourcePort, e.Destination, e.DestinationPort = e.ReplySource, e.ReplySourcePort, e.ReplyDestination, e.ReplyDestinationPort
		}
		e.ReplySource, e.ReplyDestination, e.ReplySourcePort, e.ReplyDestinationPort = "", "", 0, 0
		e.Packets, e.Bytes, e.ReplyPackets, e.ReplyBytes = nil, nil, nil, nil
	}
	if e.Direction == "nat" {
		// NFLOG precedes the translation. A reply tuple here can still be
		// the original one, or represent only the first leg of hairpin NAT.
		e.NAT = false
		e.ReplySource, e.ReplyDestination = "", ""
		e.ReplySourcePort, e.ReplyDestinationPort = 0, 0
	}
	return e, true
}

func packetTuple(e *Event, b []byte) {
	if len(b) == 0 {
		return
	}
	var off int
	switch {
	case b[0]>>4 == 4 && len(b) >= 20:
		e.Source, e.Destination, e.Protocol = addrString(b[12:16]), addrString(b[16:20]), b[9]
		off = int(b[0]&15) * 4
		if off < 20 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return
		}
	case b[0]>>4 == 6 && len(b) >= 40:
		e.Source, e.Destination, e.Protocol = addrString(b[8:24]), addrString(b[24:40]), b[6]
		off = 40
		for off+2 <= len(b) {
			next := b[off]
			switch e.Protocol {
			case 0, 43, 60:
				off += (int(b[off+1]) + 1) * 8
			case 51:
				off += (int(b[off+1]) + 2) * 4
			case 44:
				if off+8 > len(b) || binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
					return
				}
				off += 8
			default:
				goto ports
			}
			e.Protocol = next
		}
	default:
		return
	}
ports:
	if off+4 <= len(b) && (e.Protocol == 6 || e.Protocol == 17 || e.Protocol == 132) {
		e.SourcePort, e.DestinationPort = u16(b[off:off+2]), u16(b[off+2:off+4])
	}
}

// DecodeConnection exposes the same tuple parsing used by traffic ingestion.
func DecodeConnection(data []byte) (Event, bool) {
	var e Event
	if len(data) < 4 {
		return e, false
	}
	return (*Collector)(nil).ConnectionAttributes(data[4:])
}

// ConnectionAttributes keeps NFQUEUE, NFLOG and conntrack flow IDs identical.
func (c *Collector) ConnectionAttributes(data []byte) (Event, bool) {
	var e Event
	if c == nil {
		c = &Collector{}
	}
	ok := c.fillConntrack(&e, attributes(data))
	return e, ok
}

// PacketObservation records the actual tuple at FORWARD, after DNAT and
// before SNAT. The conntrack ID links it to the independent translation log.
func (c *Collector) PacketObservation(data, ct []byte, reply bool, in, out uint32) (Event, bool) {
	e := Event{Trace: HeaderTrace(data), At: time.Now().UnixMilli(), Direction: "original", In: in, Out: out}
	if reply {
		e.Direction = "reply"
	}
	packetTuple(&e, data)
	if e.Source == "" {
		return Event{}, false
	}
	if conn, ok := c.ConnectionAttributes(ct); ok {
		e.FlowID, e.Zone = conn.FlowID, conn.Zone
	}
	n, one := uint64(len(data)), uint64(1)
	e.Bytes, e.Packets = &n, &one
	return e, true
}

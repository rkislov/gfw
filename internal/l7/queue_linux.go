package l7

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
	"golang.org/x/sys/unix"
)

// NFNETLINK_QUEUE. Request conntrack metadata so both directions, including
// NAT, use the same flow identity and the firewall's confirmed rule label.
const (
	packetMsg  = 0x300
	verdictMsg = 0x301
	configMsg  = 0x302
)

var native = binary.NativeEndian
var network = binary.BigEndian

func attr(buf []byte, kind uint16, data []byte) []byte {
	n := len(data) + 4
	buf = native.AppendUint16(buf, uint16(n))
	buf = native.AppendUint16(buf, kind)
	buf = append(buf, data...)
	return append(buf, make([]byte, (-n)&3)...)
}
func message(kind uint16) []byte {
	b := make([]byte, 20, 76)
	native.PutUint16(b[4:], kind)
	native.PutUint16(b[6:], unix.NLM_F_REQUEST)
	network.PutUint16(b[18:], Queue)
	return b
}
func send(fd int, b []byte) error {
	native.PutUint32(b, uint32(len(b)))
	return unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
func listen() (int, error)                  { return listenQueue(Queue) }
func listenQueue(queue uint16) (int, error) { return openQueue(queue, nil) }
func openQueue(queue uint16, pending *[][]byte) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err = configurePending(fd, queue, pending); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("NFQUEUE %d: %w", queue, err)
	}
	return fd, nil
}
func configure(fd int) error                    { return configureQueue(fd, Queue) }
func configureQueue(fd int, queue uint16) error { return configurePending(fd, queue, nil) }
func configurePending(fd int, queue uint16, pending *[][]byte) error {
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	// Ask the kernel for ingress timestamps while strict auditing is
	// active. Some drivers do not supply one. Never synthesize a join key.
	audit := queue >= AuditQueue && queue < AuditQueue+traffic.MaxPacketLanes
	if audit {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	}
	depth := uint32(4096)
	if audit {
		depth = auditQueueDepth()
	}
	rcv := max(32<<20, int(depth)*2048)
	if !audit || unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, rcv) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	}
	timeout := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return err
	}
	b := attr(message(configMsg), 1, []byte{1, 0, 0, 0}) // BIND
	b = attr(b, 2, []byte{0, 0, 255, 255, 2})            // COPY_PACKET
	b = attr(b, 3, network.AppendUint32(nil, depth))
	b = attr(b, 4, network.AppendUint32(nil, 2)) // mask, flags: NFQA_CFG_F_CONNTRACK
	b = attr(b, 5, network.AppendUint32(nil, 2))
	network.PutUint16(b[18:], queue)
	native.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	if err := send(fd, b); err != nil {
		return err
	}
	// An already installed hook can deliver packets between BIND and
	// its ACK. Preserve their order and process them before polling the fd.
	ack := make([]byte, 128<<10)
	bytes := 0
	for {
		n, from, err := unix.Recvfrom(fd, ack, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n < 20 || from.(*unix.SockaddrNetlink).Pid != 0 || int(native.Uint32(ack)) > n {
			return errors.New("invalid queue ACK")
		}
		if pending != nil && native.Uint16(ack[4:]) == packetMsg && network.Uint16(ack[18:]) == queue {
			bytes += n
			if bytes > 32<<20 || len(*pending) >= 4096 {
				return errors.New("NFQUEUE startup buffer full")
			}
			*pending = append(*pending, append([]byte(nil), ack[:n]...))
			continue
		}
		if native.Uint16(ack[4:]) != unix.NLMSG_ERROR {
			return errors.New("invalid queue ACK")
		}
		if code := int32(native.Uint32(ack[16:])); code != 0 {
			return syscall.Errno(-code)
		}
		return nil
	}
}
func verdict(fd int, id uint32, pass bool, marks ...uint32) error {
	return verdictQueue(fd, Queue, id, pass, marks...)
}
func verdictQueue(fd int, queue uint16, id uint32, pass bool, marks ...uint32) error {
	var buf [40]byte
	var mark uint32
	if len(marks) > 0 {
		mark = marks[0]
	}
	return sendVerdicts(fd, appendVerdict(buf[:0], queue, id, pass, mark))
}

// Every message carries its own ID, action and optional routing mark.
// A batch verdict would apply decisions to unrelated, still-pending flows.
func appendVerdict(out []byte, queue uint16, id uint32, pass bool, mark uint32) []byte {
	size := 32
	if pass && mark != 0 {
		size += 8
	}
	msg := out[len(out) : len(out)+size]
	clear(msg)
	native.PutUint32(msg, uint32(size))
	native.PutUint16(msg[4:], verdictMsg)
	native.PutUint16(msg[6:], unix.NLM_F_REQUEST)
	native.PutUint32(msg[8:], id)
	network.PutUint16(msg[18:], queue)
	native.PutUint16(msg[20:], 12)
	native.PutUint16(msg[22:], 2)
	if pass {
		network.PutUint32(msg[24:], 1)
	}
	network.PutUint32(msg[28:], id)
	if size > 32 {
		native.PutUint16(msg[32:], 8)
		native.PutUint16(msg[34:], 3)
		network.PutUint32(msg[36:], mark)
	}
	return out[:len(out)+size]
}

func sendVerdicts(fd int, messages []byte) error {
	for {
		err := unix.Sendto(fd, messages, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if err != unix.EINTR {
			return err
		}
	}
}

func attributes(data []byte) (a [24][]byte) {
	for len(data) >= 4 {
		n := int(native.Uint16(data))
		k := int(native.Uint16(data[2:]) & 0x3fff)
		step := (n + 3) &^ 3
		// NFQA_PAYLOAD can end at nlmsg_len without the alignment padding.
		if n < 4 || n > len(data) {
			break
		}
		if k < len(a) {
			a[k] = data[4:n]
		}
		data = data[min(step, len(data)):]
	}
	return
}

type frame struct {
	reply  bool
	marked bool
	hasID  bool
	id     uint32
	label  uint64
	buf    *[2048]byte
	packet []byte
	event  traffic.Event
}

func decode(c *traffic.Collector, b []byte) (f frame, ok bool) {
	if len(b) < 20 || native.Uint16(b[4:]) != packetMsg || network.Uint16(b[18:]) != Queue {
		return
	}
	n := native.Uint32(b)
	if n < 20 || n > uint32(len(b)) {
		return
	}
	a := attributes(b[20:n])
	if len(a[1]) < 7 { // NFQA_PACKET_HDR: id, hardware protocol, hook
		return
	}
	f.hasID = true // zero is a valid packet ID after rollover
	f.id = network.Uint32(a[1])
	f.packet = a[10]
	f.marked = len(a[3]) == 4 && network.Uint32(a[3]) != 0
	f.reply = len(a[12]) == 4 && network.Uint32(a[12]) >= 3 // NFQA_CT_INFO, IP_CT_IS_REPLY
	ct := attributes(a[11])
	if len(ct[22]) < 8 || len(ct[12]) != 4 || len(f.packet) == 0 || len(a[13]) != 0 {
		return
	}
	f.label = native.Uint64(ct[22])
	f.event, ok = c.ConnectionAttributes(a[11])
	f.event.SetKernelStamp(a[4])
	if f.marked {
		f.event.SetTicket(network.Uint32(a[3]))
	}
	if len(a[5]) == 4 {
		f.event.In = network.Uint32(a[5])
	}
	if len(a[6]) == 4 {
		f.event.Out = network.Uint32(a[6])
	}
	return
}

func auditQueueDepth() uint32 {
	n, err := strconv.ParseUint(os.Getenv("GFW_AUDIT_QUEUE_DEPTH"), 10, 32)
	if err != nil || n < 4096 || n > 131072 {
		return 4096
	}
	return uint32(n)
}

package l7

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"log"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// ObserveMirror reads the private SPAN link only. Classification is passive,
// and only labels (never IP addresses or payloads) leave the collector.
func ObserveMirror(ctx context.Context, emit func(Class)) error {
	dev, e := net.InterfaceByName("fastids")
	if e != nil {
		return e
	}
	fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	// A burst on the private SPAN link can arrive faster than the user-space
	// classifier. Limit this socket only. Never change host sysctls.
	const burst = 48 << 20
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, burst) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, burst)
	}
	var read, packets, drops uint64
	// PACKET_STATISTICS resets the kernel counters on each successful read.
	collect := func() {
		stats, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
		if err != nil {
			log.Printf("nDPI PACKET_STATISTICS: %v", err)
			return
		}
		packets += uint64(stats.Packets)
		drops += uint64(stats.Drops)
		log.Printf("nDPI IPv4 packets=%d read=%d drops=%d", packets, read, drops)
	}
	defer collect()
	var proto [2]byte
	binary.BigEndian.PutUint16(proto[:], unix.ETH_P_IP)
	if e = unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: dev.Index, Protocol: binary.NativeEndian.Uint16(proto[:])}); e != nil {
		return e
	}
	w, e := start()
	if e != nil {
		return e
	}
	defer w.close()
	seed := maphash.MakeSeed()
	b := make([]byte, 65535)
	for ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, 500)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		if n == 0 {
			continue
		}
		n, _, e = unix.Recvfrom(fd, b, unix.MSG_DONTWAIT)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		read++
		if read%1000000 == 0 {
			collect()
		}
		if n < 20 || b[0]>>4 != 4 {
			continue
		}
		h := int(b[0]&15) * 4
		size := int(binary.BigEndian.Uint16(b[2:4]))
		if h < 20 || size < h || size > n || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			continue
		}
		a, z := uint64(binary.BigEndian.Uint32(b[12:16]))<<16, uint64(binary.BigEndian.Uint32(b[16:20]))<<16
		if b[9] == 6 || b[9] == 17 {
			if size < h+4 {
				continue
			}
			a |= uint64(binary.BigEndian.Uint16(b[h : h+2]))
			z |= uint64(binary.BigEndian.Uint16(b[h+2 : h+4]))
		}
		id := maphash.Comparable(seed, [3]uint64{min(a, z), max(a, z), uint64(b[9])})
		v, e := w.detect(id, b[:size], time.Now())
		if e != nil {
			return e
		}
		emit(v)
	}
	return nil
}

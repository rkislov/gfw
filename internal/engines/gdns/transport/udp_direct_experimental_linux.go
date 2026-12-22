//go:build linux && gdns_udp_addrport && gdns_udp_direct

// Copyright 2026 Кислов Роман Сергеевич
// SPDX-License-Identifier: Apache-2.0
package transport

import "golang.org/x/sys/unix"

const directUDPWrite = true

// Only attempt an atomic nonblocking IPv4 datagram send. RawConn.Control keeps
// the descriptor alive without serializing writers. Deadlines, IPv6, closed
// sockets and any syscall error retain net.UDPConn's normal path. No queue,
// retries, partial datagrams or goroutine scheduling are added here. Once a
// write deadline has been configured, keep the regular path permanently: this
// also preserves semantics for concurrent deadline setters.
func tryDirectUDPWrite(c *packetUDPConn, b []byte, peer *udpPacketPeer) (int, bool) {
	if c.raw == nil || c.writeDeadlineUsed.Load() || !peer.remote.Addr().Is4() {
		return 0, false
	}
	destination := unix.SockaddrInet4{Port: int(peer.remote.Port()), Addr: peer.remote.Addr().As4()}
	var n int
	var sendErr error
	err := c.raw.Control(func(fd uintptr) {
		n, sendErr = unix.SendmsgN(int(fd), b, peer.replyControl, &destination, unix.MSG_DONTWAIT)
	})
	return n, err == nil && sendErr == nil
}

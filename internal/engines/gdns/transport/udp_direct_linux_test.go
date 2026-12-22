//go:build linux && gdns_udp_addrport && gdns_udp_direct

// Copyright 2026 Кислов Роман Сергеевич
// SPDX-License-Identifier: Apache-2.0
package transport

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestDirectUDPDeadlineCloseAndFallback(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c := wrapUDPPacketConn(listener).(*packetUDPConn)
	defer c.Close()
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	peer := &udpPacketPeer{remote: dst.LocalAddr().(*net.UDPAddr).AddrPort()}
	payload := []byte("direct")
	if n, ok := tryDirectUDPWrite(c, payload, peer); !ok || n != len(payload) {
		t.Fatalf("direct path not exercised: %d %v", n, ok)
	}
	dst.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 100)
	n, source, err := dst.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "direct" || source.String() != listener.LocalAddr().String() {
		t.Fatalf("datagram/source: %v %v", source, err)
	}
	for _, set := range []func(time.Time) error{c.SetDeadline, c.SetWriteDeadline} {
		if err := set(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, ok := tryDirectUDPWrite(c, payload, peer); ok {
			t.Fatal("bypassed deadline")
		}
		if _, err := c.WriteTo(payload, peer); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("deadline error: %v", err)
		}
		if err := set(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.WriteTo(payload, peer); err != nil {
			t.Fatal(err)
		}
		if _, _, err := dst.ReadFromUDP(buffer); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := tryDirectUDPWrite(c, payload, peer); ok {
		t.Fatal("deadline configuration must permanently retain normal path")
	}
	// EMSGSIZE must reach the ordinary error path rather than reporting success.
	if _, ok := tryDirectUDPWrite(c, make([]byte, 65536), peer); ok {
		t.Fatal("accepted oversized datagram")
	}
	if _, err := c.WriteTo(make([]byte, 65536), peer); err == nil {
		t.Fatal("oversized fallback lost error")
	}
	address := listener.LocalAddr().String()
	c.Close()
	if _, err := c.WriteTo(payload, peer); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed socket error: %v", err)
	}
	rebound, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	rebound.Close()
}

//go:build linux && gdns_udp_addrport && !gdns_udp_direct

// Copyright 2026 Кислов Роман Сергеевич
// SPDX-License-Identifier: Apache-2.0
package transport

const directUDPWrite = false

func tryDirectUDPWrite(c *packetUDPConn, b []byte, peer *udpPacketPeer) (int, bool) { return 0, false }

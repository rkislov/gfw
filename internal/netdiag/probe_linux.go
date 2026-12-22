package netdiag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Each run sends only ICMP Echo to a single resolved address. Binding the
// socket before sending also constrains route selection on multihomed hosts.
func probe(ctx context.Context, out *Result, dst netip.Addr) error {
	req := out.Request
	network, bind, proto := "ip4:icmp", "0.0.0.0", 1
	var echo icmp.Type = ipv4.ICMPTypeEcho
	if dst.Is6() {
		network, bind, proto = "ip6:ipv6-icmp", "::", 58
		echo = ipv6.ICMPTypeEchoRequest
	}
	var lc net.ListenConfig
	if req.Interface != "" {
		lc.Control = func(_, _ string, raw syscall.RawConn) error {
			var inner error
			if err := raw.Control(func(fd uintptr) { inner = unix.BindToDevice(int(fd), req.Interface) }); err != nil {
				return err
			}
			return inner
		}
	}
	conn, err := lc.ListenPacket(ctx, network, bind)
	if err != nil {
		return errors.New("Не удалось открыть ICMP на выбранном интерфейсе. Проверьте права агента")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var setTTL func(int) error
	if dst.Is4() {
		setTTL = ipv4.NewPacketConn(conn).SetTTL
	} else {
		setTTL = ipv6.NewPacketConn(conn).SetHopLimit
	}
	var token [10]byte
	rand.Read(token[:])
	id := int(binary.BigEndian.Uint16(token[:2]))
	target := &net.IPAddr{IP: net.IP(dst.AsSlice()), Zone: dst.Zone()}
	buf := make([]byte, 2048)
	trace := req.Tool == "traceroute"
	for seq := 1; seq <= req.Count; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if trace && setTTL(seq) != nil {
			return errors.New("Ядро не поддерживает изменение TTL")
		}
		msg := icmp.Message{Type: echo, Body: &icmp.Echo{ID: id, Seq: seq, Data: token[2:]}}
		packet, err := msg.Marshal(nil)
		if err != nil {
			return err
		}
		start := time.Now()
		if conn.SetDeadline(start.Add(time.Second)) != nil {
			return errors.New("Проверка прервана")
		}
		if _, err = conn.WriteTo(packet, target); err != nil {
			return errors.New("Не удалось отправить ICMP. Проверьте маршрут и выбранный интерфейс")
		}
		step := Step{Seq: seq, Status: "timeout"}
		for {
			n, peer, err := conn.ReadFrom(buf)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return errors.New("Ошибка получения ответа ICMP")
			}
			from, _ := netip.AddrFromSlice(peer.(*net.IPAddr).IP)
			from = from.Unmap()
			status := matchReply(buf[:n], proto, from, dst, id, seq, token[2:])
			if status == "" {
				continue
			}
			step.Address = from.String()
			step.Status = status
			step.MS = float64(time.Since(start).Microseconds()) / 1000
			break
		}
		out.Steps = append(out.Steps, step)
		if trace && (step.Status == "reply" || step.Status == "unreachable") {
			break
		}
		if !trace && seq < req.Count {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(max(0, time.Second-time.Since(start))):
			}
		}
	}
	return nil
}

// ICMP errors quote the original IP header and at least eight bytes of Echo.
// Ignore unrelated traffic received on the raw socket, including other runs.
func matchReply(data []byte, proto int, from, dst netip.Addr, id, seq int, token []byte) string {
	m, err := icmp.ParseMessage(proto, data)
	if err != nil {
		return ""
	}
	dst = dst.WithZone("")
	switch body := m.Body.(type) {
	case *icmp.Echo:
		if (m.Type == ipv4.ICMPTypeEchoReply || m.Type == ipv6.ICMPTypeEchoReply) && m.Code == 0 && from == dst && body.ID == id && body.Seq == seq && string(body.Data) == string(token) {
			return "reply"
		}
	case *icmp.TimeExceeded:
		if m.Code == 0 && quotedEcho(body.Data, dst, id, seq) {
			return "hop"
		}
	case *icmp.DstUnreach:
		if quotedEcho(body.Data, dst, id, seq) {
			return "unreachable"
		}
	}
	return ""
}
func quotedEcho(b []byte, dst netip.Addr, id, seq int) bool {
	var offset int
	if dst.Is4() {
		if len(b) < 20 || b[0]>>4 != 4 || b[9] != 1 || netip.AddrFrom4([4]byte(b[16:20])) != dst {
			return false
		}
		offset = int(b[0]&15) * 4
		if offset < 20 || offset+8 > len(b) || b[offset] != 8 {
			return false
		}
	} else {
		if len(b) < 48 || b[0]>>4 != 6 || b[6] != 58 || netip.AddrFrom16([16]byte(b[24:40])) != dst || b[40] != 128 {
			return false
		}
		offset = 40
	}
	return int(binary.BigEndian.Uint16(b[offset+4:])) == id && int(binary.BigEndian.Uint16(b[offset+6:])) == seq
}

package l7

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Keep bounded contiguous data only while the first request is incomplete.
type hostProbe struct {
	next     uint32
	data     []byte
	finished bool
}

func (s *shard) clearProbe(v *entry) {
	s.buffered -= cap(v.probe.data)
	v.probe = hostProbe{finished: true}
}

func (s *shard) probeHost(v *entry, f frame) (string, bool) {
	p := &v.probe
	if p.finished || len(f.packet) == 0 || f.event.Protocol != 6 {
		return "", false
	}
	if f.reply {
		return "", true
	}
	first := layers.LayerTypeIPv4
	if f.packet[0]>>4 == 6 {
		first = layers.LayerTypeIPv6
	}
	packet := gopacket.NewPacket(f.packet, first, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || tcp.RST || tcp.FIN {
		return "", false
	}
	if len(tcp.Payload) == 0 {
		return "", true
	}
	b := tcp.Payload
	if len(p.data) > 0 {
		off := int32(p.next - tcp.Seq)
		if off < 0 {
			return "", true
		}
		if int(off) >= len(b) {
			return "", true
		}
		b = b[off:]
	}
	n := min(len(b), maxHello-len(p.data))
	p.next = tcp.Seq + uint32(len(tcp.Payload))
	if len(p.data) > 0 {
		s.buffered -= cap(p.data)
		b = append(p.data, b[:n]...)
	} else {
		b = b[:n]
	}
	h, more := visibleHost(b)
	if more && len(b) < maxHello && s.buffered+maxHello <= 4<<20 {
		if len(p.data) == 0 {
			b = append([]byte(nil), b...)
		}
		p.data = b
		s.buffered += cap(b)
		return "", true
	}
	p.data = nil
	p.finished = true
	return h, false
}

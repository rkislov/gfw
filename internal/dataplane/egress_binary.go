package dataplane

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Versioned binary copy of the exact ordered entries used by orderedVPP.
// The module merges wildcard and exact-port candidates in policy order.
const entrySize = 104

func (a *PortACL) policyImage() ([]byte, error) {
	if len(a.entries) == 0 || len(a.entries) > maxEntries+3 {
		return nil, fmt.Errorf("пустая или слишком большая ACL GFW")
	}
	width, version := entrySize, "GFW1"
	if len(a.schedules) > 0 {
		width, version = 128, "GFW2"
	}
	data := make([]byte, 8+width*len(a.entries))
	copy(data, version)
	binary.BigEndian.PutUint32(data[4:], uint32(len(a.entries)))
	for i, e := range a.entries {
		if !aclID.MatchString(e.id) || e.src.Addr().BitLen() != e.dst.Addr().BitLen() || e.action != "accept" && e.action != "drop" {
			return nil, fmt.Errorf("некорректная запись ACL %d", i)
		}
		row := data[8+i*width:][:width]
		row[0] = 4
		if e.src.Addr().Is6() {
			row[0] = 6
		}
		row[1], row[2], row[3] = e.proto, byte(e.src.Bits()), byte(e.dst.Bits())
		if e.action == "accept" {
			row[4] = 1
		}
		binary.BigEndian.PutUint16(row[6:], e.port)
		copy(row[8:24], e.src.Addr().AsSlice())
		copy(row[24:40], e.dst.Addr().AsSlice())
		copy(row[40:104], e.id)
		if s, ok := a.schedules[e.id]; ok {
			if len(s.Days) == 0 {
				row[5] = 127
			}
			for _, d := range s.Days {
				row[5] |= 1 << d
			}
			binary.BigEndian.PutUint16(row[104:], uint16(s.StartMinute))
			binary.BigEndian.PutUint16(row[106:], uint16(s.EndMinute))
			if s.NotBefore != nil {
				binary.BigEndian.PutUint64(row[108:], uint64(s.NotBefore.Unix()))
			}
			until := uint64(1<<63 - 1)
			if s.Expires != nil {
				until = uint64(s.Expires.Unix())
			}
			binary.BigEndian.PutUint64(row[116:], until)
		}
	}
	return data, nil
}

// UDPImage reproduces the port-only ACL, including its non-UDP fallthrough.
// Used by the isolated parity harness, never as the primary firewall.
func (a *PortACL) UDPImage() ([]byte, error) {
	if len(a.ordered) == 0 {
		return nil, fmt.Errorf("ожидается ACL UDP")
	}
	var p PortACL
	for _, r := range a.ordered {
		p.entries = append(p.entries, entry{a.src, netip.MustParsePrefix(r.Destination), 17, uint16(r.DestinationPort), r.ID, r.Action})
	}
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	p.entries = append(p.entries, entry{v4, v4, 17, 0, "deny-udp", "drop"}, entry{v4, v4, 0, 0, "primary4", "accept"}, entry{v6, v6, 0, 0, "primary6", "accept"})
	return p.policyImage()
}

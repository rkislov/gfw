package traffic

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// HeaderTrace is a correlation hint, never a deduplication key. NAT, hop
// limits, checksums and routing marks must not change it. Repeated packets
// can have the same header. Keep the independent event IDs in that case.
// The VPP output feature constructs the same 16 bytes (wire version 3).
func HeaderTrace(ip []byte) string {
	var tag [16]byte
	if len(ip) < 20 {
		return ""
	}
	tag[0] = ip[0] >> 4
	off := 40
	switch tag[0] {
	case 4:
		off = int(ip[0]&15) * 4
		if off < 20 || ip[6]&63 != 0 || ip[7] != 0 {
			return ""
		}
		tag[1] = ip[9]
		copy(tag[2:6], ip[2:6])
	case 6:
		if len(ip) < 40 {
			return ""
		}
		tag[1] = ip[6]
		copy(tag[2:4], ip[4:6])
		tag[4] = ip[1] & 15
		copy(tag[5:7], ip[2:4])
	default:
		return ""
	}
	length := int(binary.BigEndian.Uint16(tag[2:]))
	if tag[0] == 6 {
		length += 40
	}
	if length < off || off > len(ip) {
		return ""
	}
	l4 := ip[off:min(length, len(ip))]
	switch tag[1] {
	case 6:
		if len(l4) < 14 {
			return ""
		}
		tag[7] = l4[13]
		copy(tag[8:], l4[4:12])
	case 17:
		if len(l4) < 8 {
			return ""
		}
		if len(l4) >= 20 && (binary.BigEndian.Uint16(l4) == 53 || binary.BigEndian.Uint16(l4[2:]) == 53) {
			copy(tag[8:10], l4[8:10]) // DNS transaction ID
			tag[10] = l4[10] & 128
		}
	case 89, 112:
		// OSPF and VRRP have no ports. Keep version, type, and router
		// ID / VRID and priority. Do not copy any authentication data.
		if len(l4) < 8 {
			return ""
		}
		copy(tag[8:10], l4[:2])
		if tag[1] == 89 {
			copy(tag[10:14], l4[4:8])
		} else {
			copy(tag[10:12], l4[2:4])
		}
	case 1, 58:
		if len(l4) < 8 {
			return ""
		}
		copy(tag[8:10], l4[:2])
		copy(tag[10:12], l4[6:8])
	default:
		return ""
	}
	return traceDigest(tag[:])
}

func traceDigest(tag []byte) string {
	sum := sha256.Sum256(tag)
	var digest [32]byte
	hex.Encode(digest[:], sum[:16])
	return string(digest[:])
}

// SetKernelStamp reads an optional NFQUEUE or NFLOG timeval in network order.
func (e *Event) SetKernelStamp(stamp []byte) {
	if len(stamp) != 16 {
		return
	}
	sec, us := binary.BigEndian.Uint64(stamp), binary.BigEndian.Uint64(stamp[8:])
	if sec > 0 && sec < 1<<33 && us < 1_000_000 {
		e.KernelUS = int64(sec*1_000_000 + us)
	}
}

// A temporary Linux packet mark, never a conntrack mark or ACK identity.
// Only the opt-in paired FORWARD hooks own this namespace. Unmarked rules
// and earlier versions still use kernel time and the independent trace.
const TicketBase uint32 = 0xa0000000
const TicketMask uint32 = 0xf0000000

func (e *Event) SetTicket(mark uint32) {
	e.Ticket = 0
	if mark&TicketMask == TicketBase {
		e.Ticket = mark
	}
}

// Preserve the 28-column RowBinary ABI and existing L7 field positions.
// Append the header key, kernel time, FORWARD ticket and optional NFQUEUE ID + 1.
func (e *Event) wireFlow() string {
	var buf [128]byte
	return string(e.appendWireFlow(buf[:0]))
}

// Append to the caller's row scratch space. A strict packet typically has
// three numeric suffixes. Avoid building a new string for every field.
func (e *Event) appendWireFlow(dst []byte) []byte {
	dst = append(dst, e.FlowID...)
	if e.Kind == "vpp" && (e.L7Ordinal != nil || e.identity.present()) {
		return e.appendVPPFlow(dst)
	}
	if e.Trace == "" && e.QueueIDPlusOne == 0 {
		return dst
	}
	fields := strings.Count(e.FlowID, "|")
	if fields > 5 {
		return dst
	}
	dst = append(dst, "||||||"[:6-fields]...)
	dst = append(dst, e.Trace...)
	if e.KernelUS > 0 || e.Ticket != 0 || e.QueueIDPlusOne > 0 {
		dst = strconv.AppendInt(append(dst, '|'), e.KernelUS, 10)
	}
	if e.Ticket != 0 {
		dst = strconv.AppendUint(append(dst, '|'), uint64(e.Ticket), 10)
	}
	if e.QueueIDPlusOne > 0 {
		if e.Ticket == 0 {
			dst = append(dst, '|')
		}
		dst = strconv.AppendUint(append(dst, '|'), e.QueueIDPlusOne, 10)
	}
	return dst
}

func (e *Event) unpackFlow() {
	if !strings.Contains(e.FlowID, "|") {
		return
	}
	v := strings.SplitN(e.FlowID, "|", 12)
	if len(v) == 12 && e.Kind == "vpp" {
		if vppIdentityEnabled {
			if ordinal, token, ok := strings.Cut(v[11], "|"); ok {
				if !e.identity.parse(token) {
					return
				}
				v[11] = ordinal
				if ordinal == "" && v[10] == "" {
					e.FlowID = v[0] // no L7 decision, e.g. an ACL denial
				}
			}
		}
		e.unpackVPPFlow(v)
	}
	if len(v) == 10 && e.Kind == "packet" {
		if n, err := strconv.ParseUint(v[9], 10, 64); err == nil && n > 0 && n <= 1<<32 {
			e.QueueIDPlusOne = n
			if v[6] == "" {
				e.FlowID = v[0]
				e.KernelUS, _ = strconv.ParseInt(v[7], 10, 64)
				if ticket, err := strconv.ParseUint(v[8], 10, 32); err == nil {
					e.SetTicket(uint32(ticket))
				}
			}
		}
	}
	if len(v) >= 7 && len(v[6]) == 32 {
		if _, err := hex.DecodeString(v[6]); err == nil {
			e.Trace = v[6]
			if len(v) >= 9 {
				if n, err := strconv.ParseUint(v[8], 10, 32); err == nil {
					e.SetTicket(uint32(n))
				}
			}
			if len(v) >= 8 {
				e.KernelUS, _ = strconv.ParseInt(v[7], 10, 64)
			}
			e.FlowID = v[0]
		}
	}
	if e.Kind == "l7" && len(v) >= 5 {
		if e.Trace == "" {
			v = strings.SplitN(e.FlowID, "|", 6)
		}
		if len(v) >= 6 {
			e.User = v[5]
		}
		e.FlowID, e.Master, e.Application, e.Category, e.Group = v[0], v[1], v[2], v[3], v[4]
	}
}

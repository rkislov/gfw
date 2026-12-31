package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/url"
)

// Keep the wire order in sync with gfw_traffic_v1. The two display-only
// fields (country and rule name) are resolved at query time.
func appendRow(b []byte, e *Event) []byte {
	str := func(s string) { b = binary.AppendUvarint(b, uint64(len(s))); b = append(b, s...) }
	le := binary.LittleEndian
	str(e.EventID)
	str(e.Device)
	str(e.Boot)
	str(e.Namespace)
	b = le.AppendUint64(b, uint64(e.At))
	str(e.Kind)
	if e.Trace == "" && e.QueueIDPlusOne == 0 && e.L7Ordinal == nil && !e.identity.present() {
		str(e.FlowID)
	} else {
		var scratch [192]byte
		flow := e.appendWireFlow(scratch[:0])
		b = binary.AppendUvarint(b, uint64(len(flow)))
		b = append(b, flow...)
	}
	b = le.AppendUint16(b, e.Zone)
	str(e.Source)
	str(e.Destination)
	b = le.AppendUint16(b, e.SourcePort)
	b = le.AppendUint16(b, e.DestinationPort)
	str(e.ReplySource)
	str(e.ReplyDestination)
	b = le.AppendUint16(b, e.ReplySourcePort)
	b = le.AppendUint16(b, e.ReplyDestinationPort)
	b = append(b, e.Protocol, 0)
	if e.NAT {
		b[len(b)-1] = 1
	}
	for _, v := range []*uint64{e.Bytes, e.Packets, e.ReplyBytes, e.ReplyPackets} {
		if v == nil {
			b = append(b, 1)
		} else {
			b = le.AppendUint64(append(b, 0), *v)
		}
	}
	str(e.Rule)
	b = le.AppendUint64(b, uint64(e.Revision))
	str(e.Action)
	str(e.Direction)
	b = le.AppendUint32(b, e.In)
	return le.AppendUint32(b, e.Out)
}

var errRow = errors.New("invalid traffic RowBinary data")

func readRow(b []byte) (Event, []byte, error)               { return parseRow(b, true) }
func parseRow(b []byte, decode bool) (Event, []byte, error) { return scanRow(b, decode, false) }
func scanRow(b []byte, decode, audit bool) (Event, []byte, error) {
	return decodeRow(b, decode, audit, nil)
}

// Only the Native converter borrows the slices. They point into the frozen
// bulk and must be copied into the columns before the next row is read.
type nativeStrings struct {
	counts                                             [4]uint64
	present                                            [4]bool
	id, device, boot, ns, flow, src, dst, rs, rd, rule []byte
}

// Reuse fixed low-cardinality values without retaining references to
// the mutable RowBinary input. Unknown values still round-trip verbatim.
func auditValue(raw []byte) string {
	switch string(raw) {
	case "packet":
		return "packet"
	case "rule":
		return "rule"
	case "vpp":
		return "vpp"
	case "l7":
		return "l7"
	case "original":
		return "original"
	case "reply":
		return "reply"
	case "observed":
		return "observed"
	case "egress":
		return "egress"
	case "accept":
		return "accept"
	case "drop":
		return "drop"
	case "lan":
		return "lan"
	case "wan":
		return "wan"
	case "forward":
		return "forward"
	default:
		return string(raw)
	}
}

func decodeRow(b []byte, decode, audit bool, columns *nativeStrings) (Event, []byte, error) {
	var e Event
	str := func(s *string) bool {
		n, k := binary.Uvarint(b)
		if k <= 0 || n > uint64(len(b)-k) {
			return false
		}
		if columns != nil {
			raw := b[k : k+int(n)]
			switch s {
			case &e.EventID:
				columns.id = raw
			case &e.Device:
				columns.device = raw
			case &e.Boot:
				columns.boot = raw
			case &e.Namespace:
				columns.ns = raw
			case &e.FlowID:
				columns.flow = raw
			case &e.Source:
				columns.src = raw
			case &e.Destination:
				columns.dst = raw
			case &e.ReplySource:
				columns.rs = raw
			case &e.ReplyDestination:
				columns.rd = raw
			case &e.Rule:
				columns.rule = raw
			default:
				*s = auditValue(raw)
			}
		} else if audit && (s == &e.Kind || s == &e.Direction) {
			*s = auditValue(b[k : k+int(n)])
		} else if decode || audit && s == &e.EventID {
			*s = string(b[k : k+int(n)])
		}
		b = b[k+int(n):]
		return true
	}
	le := binary.LittleEndian
	if !str(&e.EventID) || !str(&e.Device) || !str(&e.Boot) || !str(&e.Namespace) || len(b) < 8 {
		return e, nil, errRow
	}
	e.At = int64(le.Uint64(b))
	b = b[8:]
	if !str(&e.Kind) || !str(&e.FlowID) || len(b) < 2 {
		return e, nil, errRow
	}
	e.Zone = le.Uint16(b)
	b = b[2:]
	if !str(&e.Source) || !str(&e.Destination) || len(b) < 4 {
		return e, nil, errRow
	}
	e.SourcePort = le.Uint16(b)
	e.DestinationPort = le.Uint16(b[2:])
	b = b[4:]
	if !str(&e.ReplySource) || !str(&e.ReplyDestination) || len(b) < 6 || b[5] > 1 {
		return e, nil, errRow
	}
	e.ReplySourcePort = le.Uint16(b)
	e.ReplyDestinationPort = le.Uint16(b[2:])
	e.Protocol = b[4]
	e.NAT = b[5] != 0
	b = b[6:]
	for i, p := range []**uint64{&e.Bytes, &e.Packets, &e.ReplyBytes, &e.ReplyPackets} {
		if len(b) == 0 || b[0] > 1 {
			return e, nil, errRow
		}
		if b[0] == 1 {
			b = b[1:]
			continue
		}
		if len(b) < 9 {
			return e, nil, errRow
		}
		if columns != nil {
			columns.counts[i], columns.present[i] = le.Uint64(b[1:]), true
		} else if decode {
			v := le.Uint64(b[1:])
			*p = &v
		}
		b = b[9:]
	}
	if !str(&e.Rule) || len(b) < 8 {
		return e, nil, errRow
	}
	e.Revision = int64(le.Uint64(b))
	b = b[8:]
	if !str(&e.Action) || !str(&e.Direction) || len(b) < 8 {
		return e, nil, errRow
	}
	e.In = le.Uint32(b)
	e.Out = le.Uint32(b[4:])
	return e, b[8:], nil
}

const BulkSize = 32768
const BulkBytes = 16 << 20

type Bulk struct {
	Remaining int64
	Mode      string
	Protected bool
	Replay    bool
	Cursor    int64
	Count     int
	LastID    string
	Body      []byte
}

func (b Bulk) Decode() ([]Event, error) {
	events := make([]Event, 0, b.Count)
	for range b.Count {
		e, rest, err := readRow(b.Body)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
		b.Body = rest
	}
	if len(b.Body) != 0 {
		return nil, errRow
	}
	return events, nil
}

// After an ambiguous ACK, skip only an identifiable confirmed prefix.
func (b *Bulk) SkipThrough(id string) error {
	p := b.Body
	for i := range b.Count {
		e, rest, err := scanRow(p, false, true)
		if err != nil {
			return err
		}
		if e.EventID == id {
			b.Body = rest
			b.Count -= i + 1
			return nil
		}
		p = rest
	}
	return nil
}

func (c *ClickHouse) InsertBulk(ctx context.Context, b Bulk) error {
	// Same immutable RowBinary content gets the same retry token even
	// after collector restart. The server window is finite. Keep event_id
	// for re-batched or late retries and ReplacingMergeTree reconciliation.
	return c.insertHashedBulk(ctx, b, sha256.Sum256(b.Body))
}

func (c *ClickHouse) insertHashedBulk(ctx context.Context, b Bulk, sum [32]byte) error {
	if c.destination.NativePort != "" {
		return c.insertNative(ctx, b, hex.EncodeToString(sum[:]))
	}
	body, err := c.request(ctx, "INSERT INTO "+table+" FORMAT RowBinary", bytes.NewReader(b.Body), url.Values{"async_insert": {"0"}, "insert_deduplication_token": {hex.EncodeToString(sum[:])}})
	if err == nil && len(bytes.TrimSpace(body)) != 0 {
		return errors.New("ClickHouse не подтвердил запись RowBinary")
	}
	return err
}

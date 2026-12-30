package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"sync"
)

// Hold two adjacent blocks of serials. Rotation never needs an unbounded
// scan of the device's history. Timestamp bounds use event time, not ACK time.
const auditSpan = 131072

func directionHash(bits []byte) string {
	h := sha256.Sum256(bits)
	return hex.EncodeToString(h[:])
}
func markDirection(bits []byte, index uint64, reply bool) []byte {
	for uint64(len(bits)) <= index/8 {
		bits = append(bits, 0)
	}
	if reply {
		bits[index/8] |= 1 << (index % 8)
	}
	return bits
}

type AuditWindow struct {
	Directions string `json:"directions,omitempty"`
	ReplySum   uint64 `json:"reply_sum"`
	First      uint64 `json:"first"`
	Last       uint64 `json:"last"`
	Original   uint64 `json:"original"`
	Reply      uint64 `json:"reply"`
	MinMS      int64  `json:"min_ms"`
	MaxMS      int64  `json:"max_ms"`
}
type auditLedger struct {
	mu                sync.Mutex
	previous, current AuditWindow
	prevBits, bits    []byte
}

func (l *auditLedger) record(last uint64, events []Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range events {
		serial := last - uint64(len(events)-1-i)
		a := &l.current
		if a.First != 0 && a.Last+1 != serial {
			l.previous, l.current = AuditWindow{}, AuditWindow{}
			l.prevBits, l.bits = nil, nil
		}
		if a.Last != 0 && a.Last-a.First+1 == auditSpan {
			l.previous, l.current = l.current, AuditWindow{}
			l.prevBits, l.bits = l.bits, l.prevBits[:0]
		}
		at := events[i].At
		if a.First == 0 {
			a.First = serial
			a.MinMS = at
			a.MaxMS = at
		}
		a.MinMS = min(at, a.MinMS)
		a.MaxMS = max(at, a.MaxMS)
		a.Last = serial
		l.bits = markDirection(l.bits, serial-a.First, events[i].Direction == "reply")
		switch events[i].Direction {
		case "original":
			a.Original++
		case "reply":
			a.Reply++
			a.ReplySum += serial & 0xffffffff
		}
	}
}
func (l *auditLedger) snapshot() AuditWindow {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, b := l.current, l.previous
	if b.First != 0 {
		a.First = b.First
		a.MinMS = min(a.MinMS, b.MinMS)
		a.MaxMS = max(a.MaxMS, b.MaxMS)
		a.Original += b.Original
		a.Reply += b.Reply
		a.ReplySum += b.ReplySum
	}
	if a.First != 0 {
		a.Directions = directionHash(append(l.prevBits[:len(l.prevBits):len(l.prevBits)], l.bits...))
	}
	return a
}

type AuditCheck struct {
	QueueIDs     uint64 `json:"queue_ids"`
	QueueOffsets uint64 `json:"queue_offsets"`

	DirectionsChecked bool        `json:"directions_checked"`
	DirectionsMatch   bool        `json:"directions_match"`
	ReplySum          uint64      `json:"reply_sum"`
	Missing           uint64      `json:"missing"`
	Duplicates        uint64      `json:"duplicates"`
	Window            AuditWindow `json:"window"`
	Original          uint64      `json:"original"`
	Reply             uint64      `json:"reply"`
	Rows              uint64      `json:"rows"`
	Unique            uint64      `json:"ids"`
	Matched           bool        `json:"matched"`
}

var runPattern = regexp.MustCompile("^[0-9a-f]{32}$")

func validWindow(run string, w AuditWindow) bool {
	return runPattern.MatchString(run) && w.First > 0 && w.Last >= w.First && w.Last-w.First < 2*auditSpan &&
		w.MinMS > 0 && w.MaxMS >= w.MinMS && w.MaxMS <= 1<<63-2001
}

// CheckAudit compares a frozen serial range, even if traffic continues.
// Never use FINAL: duplicates still awaiting merge are significant here.
func (c *ClickHouse) CheckAudit(ctx context.Context, run string, w AuditWindow) (AuditCheck, error) {
	var v AuditCheck
	if !validWindow(run, w) {
		return v, errors.New("Нет диапазона пакетов для сверки с ClickHouse")
	}
	params := url.Values{"param_prefix": {run + "-p-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)}, "param_start": {strconv.FormatInt(w.MinMS, 10)}, "param_end": {strconv.FormatInt(w.MaxMS, 10)}, "max_threads": {"2"}, "max_execution_time": {"6"}, "max_bytes_to_read": {"536870912"}}
	raw, err := c.request(ctx, `WITH toUInt64OrZero(substring(event_id,36)) AS serial, toUInt64OrZero(splitByChar('|',flow_id)[10]) AS q
 SELECT countIf(q BETWEEN 1 AND 4294967296) AS queue_ids,
 uniqExactIf(toUInt32(q-serial),q BETWEEN 1 AND 4294967296) AS queue_offsets,
 count() AS rows, uniqExact(serial) AS ids, countIf(direction='original') AS original, countIf(direction='reply') AS reply, sumIf(bitAnd(serial,4294967295),direction='reply') AS reply_sum,
 groupArrayIf(262144)(toUInt32(serial-{low:UInt64}),direction='reply') AS offsets,
 countIf(event_id!=concat({prefix:String},toString(serial))) AS malformed
 FROM gfw_traffic_v1
 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64} AND kind='packet'
 AND startsWith(event_id,{prefix:String}) AND serial BETWEEN {low:UInt64} AND {high:UInt64}
 FORMAT JSONEachRow`, nil, params)
	if err != nil {
		return v, err
	}
	var result struct {
		*AuditCheck
		Offsets   []uint32 `json:"offsets"`
		Malformed uint64   `json:"malformed"`
	}
	result.AuditCheck = &v
	if err = json.Unmarshal(raw, &result); err != nil {
		return v, err
	}
	v.Window = w
	v.Missing = w.Last - w.First + 1 - min(w.Last-w.First+1, v.Unique)
	v.Duplicates = v.Rows - min(v.Rows, v.Unique)
	if w.Directions != "" {
		v.DirectionsChecked = true
		bits := make([]byte, 1+(w.Last-w.First)/8)
		for _, x := range result.Offsets {
			if uint64(x) > w.Last-w.First {
				return v, errRow
			}
			markDirection(bits, uint64(x), true)
		}
		v.DirectionsMatch = uint64(len(result.Offsets)) == w.Reply && directionHash(bits) == w.Directions
	}
	v.Matched = result.Malformed == 0 && (!v.DirectionsChecked || v.DirectionsMatch) && v.ReplySum == w.ReplySum && v.Rows == w.Last-w.First+1 && v.Rows == v.Unique && v.Original == w.Original && v.Reply == w.Reply && v.Original+v.Reply == v.Rows
	return v, nil
}

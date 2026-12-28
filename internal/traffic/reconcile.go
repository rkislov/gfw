package traffic

import (
	"context"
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

type AuditWindow struct {
	ReplySum uint64 `json:"reply_sum"`
	First    uint64 `json:"first"`
	Last     uint64 `json:"last"`
	Original uint64 `json:"original"`
	Reply    uint64 `json:"reply"`
	MinMS    int64  `json:"min_ms"`
	MaxMS    int64  `json:"max_ms"`
}
type auditLedger struct {
	mu                sync.Mutex
	previous, current AuditWindow
}

func (l *auditLedger) record(last uint64, events []Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range events {
		serial := last - uint64(len(events)-1-i)
		a := &l.current
		if a.First != 0 && a.Last+1 != serial {
			l.previous, l.current = AuditWindow{}, AuditWindow{}
		}
		if a.Last != 0 && a.Last-a.First+1 == auditSpan {
			l.previous, l.current = l.current, AuditWindow{}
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
	return a
}

type AuditCheck struct {
	ReplySum   uint64      `json:"reply_sum"`
	Missing    uint64      `json:"missing"`
	Duplicates uint64      `json:"duplicates"`
	Window     AuditWindow `json:"window"`
	Original   uint64      `json:"original"`
	Reply      uint64      `json:"reply"`
	Rows       uint64      `json:"rows"`
	Unique     uint64      `json:"ids"`
	Matched    bool        `json:"matched"`
}

var runPattern = regexp.MustCompile("^[0-9a-f]{32}$")

// CheckAudit compares a frozen serial range, even if traffic continues.
// Never use FINAL: duplicates still awaiting merge are significant here.
func (c *ClickHouse) CheckAudit(ctx context.Context, run string, w AuditWindow) (AuditCheck, error) {
	var v AuditCheck
	if !runPattern.MatchString(run) || w.First == 0 || w.Last < w.First || w.Last-w.First >= 2*auditSpan || w.MinMS <= 0 || w.MaxMS < w.MinMS {
		return v, errors.New("Нет диапазона пакетов для сверки с ClickHouse")
	}
	params := url.Values{"param_prefix": {run + "-p-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)}, "param_start": {strconv.FormatInt(w.MinMS, 10)}, "param_end": {strconv.FormatInt(w.MaxMS, 10)}, "max_threads": {"2"}, "max_execution_time": {"6"}, "max_bytes_to_read": {"536870912"}}
	raw, err := c.request(ctx, `WITH toUInt64OrZero(substring(event_id,36)) AS serial
 SELECT count() AS rows, uniqExact(serial) AS ids, countIf(direction='original') AS original, countIf(direction='reply') AS reply, sumIf(bitAnd(serial,4294967295),direction='reply') AS reply_sum
 FROM gfw_traffic_v1
 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64} AND kind='packet'
 AND startsWith(event_id,{prefix:String}) AND serial BETWEEN {low:UInt64} AND {high:UInt64}
 FORMAT JSONEachRow`, nil, params)
	if err != nil {
		return v, err
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		return v, err
	}
	v.Window = w
	v.Missing = w.Last - w.First + 1 - min(w.Last-w.First+1, v.Unique)
	v.Duplicates = v.Rows - min(v.Rows, v.Unique)
	v.Matched = v.ReplySum == w.ReplySum && v.Rows == w.Last-w.First+1 && v.Rows == v.Unique && v.Original == w.Original && v.Reply == w.Reply && v.Original+v.Reply == v.Rows
	return v, nil
}

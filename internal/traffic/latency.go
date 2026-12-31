package traffic

import (
	"fmt"
	"math/bits"
	"sync/atomic"
	"time"
)

// Per collector, per batch. Only read after a run for qualification.
// Bucket boundaries are upper bounds in microseconds.
type stageTimes struct {
	buckets           [64]atomic.Uint64
	rows, nanos, peak atomic.Uint64
}

func (s *stageTimes) record(start time.Time, rows int) {
	ns := uint64(time.Since(start))
	s.rows.Add(uint64(rows))
	s.nanos.Add(ns)
	for v := s.peak.Load(); ns > v && !s.peak.CompareAndSwap(v, ns); v = s.peak.Load() {
	}
	s.buckets[bits.Len64((ns+999)/1000)].Add(1)
}

func (s *stageTimes) String() string {
	var n uint64
	var counts [64]uint64
	for i := range counts {
		counts[i] = s.buckets[i].Load()
		n += counts[i]
	}
	if n == 0 {
		return "-"
	}
	pct := func(p uint64) uint64 {
		var total uint64
		for i, x := range counts {
			total += x
			if total*100 >= p*n {
				return (uint64(1) << i) - 1
			}
		}
		return 0
	}
	return fmt.Sprintf("n=%d rows=%d mean_us=%d p95_us<=%d p99_us<=%d max_us=%d", n, s.rows.Load(), s.nanos.Load()/n/1000, pct(95), pct(99), s.peak.Load()/1000)
}

type auditTimings struct{ append, sync, ack, export, ips stageTimes }

func (c *Collector) RecordInspectionGate(start time.Time, n int) { c.times.ips.record(start, n) }
func (c *Collector) AuditTimings() string {
	t := &c.times
	return fmt.Sprintf("wal[%s] commit[%s] vpp_ack[%s] inspection_gate[%s] export[%s]", &t.append, &t.sync, &t.ack, &t.ips, &t.export)
}

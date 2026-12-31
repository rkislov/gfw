package traffic

import (
	"context"
	"sync"
	"time"
)

// Samples live in the agent, so a newly opened page includes recent bursts.
type QueuePoint struct {
	Original  int64 `json:"original"`
	Reply     int64 `json:"reply"`
	Egress    int64 `json:"egress"`
	Rejected  int64 `json:"rejected"`
	Drops     int64 `json:"drops"`
	At        int64 `json:"at_ms"`
	Input     int64 `json:"input"`
	Delivered int64 `json:"delivered"`
	Depth     int64 `json:"depth"`
	Age       int64 `json:"age_ms"`
	Losses    int64 `json:"losses"`
}
type queueHistory struct {
	mu     sync.Mutex
	points []QueuePoint
}

// ConfirmedRows counts retired rows across all journals since this collector
// started. It advances only after the export acknowledgement has committed.
func (c *Collector) ConfirmedRows() uint64 { return c.confirmed.Load() }

func (c *Collector) History() []QueuePoint {
	c.history.mu.Lock()
	defer c.history.mu.Unlock()
	return append([]QueuePoint(nil), c.history.points...)
}

func (c *Collector) recordHistory(ctx context.Context) {
	defer c.writer.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	prev := c.rates.started
	var received, acked, losses uint64
	var baseline bool
	var audit AuditStats
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.draining:
			return
		case <-tick.C:
		}
		op, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		s, err := c.Status(op)
		cancel()
		if err != nil {
			continue
		}
		now := time.Now()
		incoming := s.ConntrackReceived + s.NFLOGReceived + s.L7Received + s.Audit.Committed + s.Audit.VPPEgress + s.Audit.VPPDenied
		confirmed := c.confirmed.Load()
		lost := s.Lost + s.Evicted
		// A lane change replaces the set of counters. Comparing cumulative
		// values from two different sets could turn a restart into a spike.
		if baseline && s.Audit.Queues == audit.Queues && incoming >= received && confirmed >= acked && lost >= losses {
			rate := func(n uint64) int64 { return int64(float64(n)/now.Sub(prev).Seconds() + 0.5) }
			p := QueuePoint{At: now.UnixMilli(), Input: rate(incoming - received), Delivered: rate(confirmed - acked), Depth: int64(s.Queued) + s.Buffered, Losses: int64(lost - losses)}
			p.Original = rate(s.Audit.Original - audit.Original)
			p.Reply = rate(s.Audit.Reply - audit.Reply)
			p.Egress = rate(s.Audit.VPPEgress - audit.VPPEgress)
			p.Rejected = int64(s.Audit.Rejected - audit.Rejected)
			p.Drops = int64(s.Audit.KernelDrops - audit.KernelDrops)
			if s.Oldest > 0 {
				p.Age = max(0, p.At-s.Oldest)
			}
			h := &c.history
			h.mu.Lock()
			if len(h.points) == 120 {
				h.points = h.points[1:]
			}
			h.points = append(h.points, p)
			h.mu.Unlock()
		}
		audit = s.Audit
		prev, received, acked, losses, baseline = now, incoming, confirmed, lost, true
	}
}

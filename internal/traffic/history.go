package traffic

import (
	"context"
	"sync"
	"time"
)

// Samples live in the agent, so a newly opened page includes recent bursts.
type QueuePoint struct {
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
		incoming := s.ConntrackReceived + s.NFLOGReceived
		confirmed := c.confirmed.Load()
		lost := s.Lost + s.Evicted
		if baseline {
			rate := func(n uint64) int64 { return int64(float64(n)/now.Sub(prev).Seconds() + 0.5) }
			p := QueuePoint{At: now.UnixMilli(), Input: rate(incoming - received), Delivered: rate(confirmed - acked), Depth: int64(s.Queued) + s.Buffered, Losses: int64(lost - losses)}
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
		prev, received, acked, losses, baseline = now, incoming, confirmed, lost, true
	}
}

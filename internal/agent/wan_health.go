package agent

import (
	"fmt"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
)

// A sample is one scheduled round. Loss is the fraction of rounds in which
// none of the configured TCP endpoints answered, not an ICMP packet counter.
type wanHealth struct {
	WANStatus
	window         [20]bool
	cursor, missed int
}
type wanSample struct {
	latency time.Duration
	err     error
}

func (h *wanHealth) observe(m *netconfig.MultiWAN, w netconfig.WAN, r wanSample, now time.Time) {
	h.CheckedAt = now.UTC()
	if h.window[h.cursor] {
		h.missed--
	}
	h.window[h.cursor] = r.err != nil
	if r.err != nil {
		h.missed++
	}
	h.cursor = (h.cursor + 1) % len(h.window)
	h.Samples = min(h.Samples+1, len(h.window))
	h.Loss = 100 * float64(h.missed) / float64(h.Samples)
	h.LatencyMS = 0
	h.Error = ""
	switch {
	case r.err != nil:
		h.Error = "Нет ответа от контрольных узлов"
	default:
		h.LatencyMS = float64(r.latency) / float64(time.Millisecond)
		if w.MaxLatency > 0 && h.LatencyMS > float64(w.MaxLatency) {
			h.Error = fmt.Sprintf("Задержка выше %d мс", w.MaxLatency)
		}
		if w.MaxLoss > 0 && h.Samples >= 5 && h.Loss >= float64(w.MaxLoss) {
			h.Error = fmt.Sprintf("Потери от %d%%", w.MaxLoss)
		}
	}
	if h.Error != "" {
		h.Failures++
		h.Successes = 0
		if h.State == "down" || h.Failures >= m.FailureCount {
			h.State = "down"
		} else {
			h.State = "degraded"
		}
	} else {
		h.Successes++
		h.Failures = 0
		if h.State != "down" || h.Successes >= m.RecoveryCount {
			h.State = "healthy"
		} else {
			h.Error = fmt.Sprintf("Возврат после %d из %d проверок", h.Successes, m.RecoveryCount)
		}
	}
}

// Pick the lowest live tier and share it according to gateway weights.
// Without an explicit group the global policy is chosen per IP family.
func selectWAN(m *netconfig.MultiWAN, states []wanHealth, family int, group *netconfig.GatewayGroup) []int {
	var picked []int
	best := 65536
	for i, w := range m.WANs {
		if w.Family() != family || states[i].State == "down" {
			continue
		}
		tier := 1
		if group != nil {
			tier = 0
			for _, member := range group.Members {
				if member.Interface == w.Interface {
					tier = member.Tier
					break
				}
			}
			if tier == 0 {
				continue
			}
		} else if m.Mode == "failover" {
			tier = w.Metric
		}
		if tier < best {
			best = tier
			picked = nil
		}
		if tier == best {
			picked = append(picked, i)
		}
	}
	return picked
}

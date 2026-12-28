package agent

import (
	"fmt"
	"math"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
)

// A sample is one scheduled round. Loss is the fraction of rounds in which
// none of the configured TCP endpoints answered, not an ICMP packet counter.
type wanHealth struct {
	WANStatus
	window         [20]bool
	cursor, missed int
	lastRTT        float64
	hasRTT         bool
	sla            map[string]slaState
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
		if !h.hasRTT {
			h.MeanMS = h.LatencyMS
			h.hasRTT = true
		} else {
			h.MeanMS += (h.LatencyMS - h.MeanMS) / 4
			h.JitterMS += (math.Abs(h.LatencyMS-h.lastRTT) - h.JitterMS) / 4
		}
		h.lastRTT = h.LatencyMS
		if w.MaxLatency > 0 && h.LatencyMS > float64(w.MaxLatency) {
			h.Error = fmt.Sprintf("Задержка выше %d мс", w.MaxLatency)
		}
		if w.MaxLoss > 0 && h.Samples >= 5 && h.Loss >= float64(w.MaxLoss) {
			h.Error = fmt.Sprintf("Потери от %d%%", w.MaxLoss)
		}
	}
	failed := h.Error != ""
	if failed {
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
	h.updateSLA(m, w, failed)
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
			if tier == 0 || group.SDWAN != nil && !states[i].sla[group.Name].eligible {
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
	if group != nil && group.SDWAN != nil && group.SDWAN.Strategy == "latency" && len(picked) > 1 {
		winner := picked[0]
		prev := -1
		for _, i := range picked {
			if states[i].MeanMS < states[winner].MeanMS {
				winner = i
			}
			if states[i].sla[group.Name].selected {
				prev = i
			}
		}
		if prev >= 0 && states[prev].MeanMS <= states[winner].MeanMS+float64(group.SDWAN.MarginMS) {
			winner = prev
		}
		return []int{winner}
	}
	return picked
}

// SLA eligibility belongs to a group. A restrictive voice profile must not
// remove a usable uplink from the default route or a bulk transfer group.
type slaState struct {
	eligible, selected bool
	good, bad          int
}

func (h *wanHealth) updateSLA(m *netconfig.MultiWAN, w netconfig.WAN, failed bool) {
	h.Excluded = nil
	for _, g := range m.Groups {
		p := g.SDWAN
		if p == nil || g.Family != w.Family() {
			continue
		}
		for _, member := range g.Members {
			if member.Interface != w.Interface {
				continue
			}
			if h.sla == nil {
				h.sla = make(map[string]slaState)
			}
			s := h.sla[g.Name]
			if failed || p.LatencyMS > 0 && h.MeanMS > float64(p.LatencyMS) || p.JitterMS > 0 && h.JitterMS > float64(p.JitterMS) || p.Loss > 0 && h.Samples >= 5 && h.Loss > float64(p.Loss) {
				s.good = 0
				s.bad++
				if s.bad >= m.FailureCount || h.State == "down" {
					s.eligible = false
				}
			} else {
				s.bad = 0
				s.good++
				if s.good >= m.RecoveryCount {
					s.eligible = true
				}
			}
			if !s.eligible {
				h.Excluded = append(h.Excluded, g.Name)
			}
			h.sla[g.Name] = s
		}
	}
}

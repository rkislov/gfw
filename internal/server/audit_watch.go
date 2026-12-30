package server

import (
	"context"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/traffic"
)

// Supplement the per-flight delivery fence with a bounded, independent
// cross-hook sample. It cannot ACK, retry, or block a writer.
type auditSample struct {
	At    int64               `json:"at_ms"`
	State string              `json:"state"`
	Run   string              `json:"run,omitempty"`
	Check *traffic.AuditCheck `json:"check,omitempty"`
	Path  *traffic.PathReport `json:"path,omitempty"`
}

// Each point represents a separate check. Windows can overlap and must
// never be summed as received traffic or used to advance a delivery cursor.
type auditPoint struct {
	At         int64  `json:"at_ms"`
	State      string `json:"state"`
	Original   uint64 `json:"original"`
	Reply      uint64 `json:"reply"`
	Missing    uint64 `json:"missing"`
	Duplicates uint64 `json:"duplicates"`
	Conflicts  uint64 `json:"conflicts"`
	Complete   bool   `json:"complete"`
}

// Caller holds m.mu.
func (m *trafficManager) recordSample(s auditSample) {
	if m.sample == nil || s.Run == "" || s.Run != m.sample.Run || s.At <= m.sample.At {
		m.integrity = nil
	}
	m.sample = &s
	point := auditPoint{At: s.At, State: s.State}
	if s.Check != nil && s.Path != nil && s.State != "pending" {
		point.Complete = true
		point.Original, point.Reply = s.Path.OriginalPairs, s.Path.ReplyPairs
		point.Missing, point.Duplicates = s.Check.Missing, s.Check.Duplicates
		point.Conflicts = s.Path.VPPConflicts
	}
	m.integrity = append(m.integrity, point)
	if len(m.integrity) > 60 {
		m.integrity = m.integrity[len(m.integrity)-60:]
	}
}

func sampleState(st traffic.Status, c traffic.AuditCheck, p traffic.PathReport) string {
	a := st.Audit
	if a.QueueBreaks != 0 || a.Errors != 0 || a.Rejected != 0 || a.KernelDrops != 0 || a.VPPErrors != 0 || st.ConntrackLoss != 0 || st.NFLOGLoss != 0 || st.NFLOGInvalid != 0 || st.Lost != 0 || st.Evicted != 0 || st.BufferOverflow != 0 {
		return "errors"
	}
	if p.VPPConflicts != 0 || c.QueueOffsets > 1 || !c.Matched || !c.DirectionsChecked || !c.DirectionsMatch || p.Packets == 0 || p.Packets != c.Rows || p.InvalidRules != 0 || p.RuleDeficit != 0 || p.RuleSurplus != 0 || p.WrongDirection != 0 || p.TupleMismatch != 0 || p.MissingRule != 0 || p.FlowConflicts != 0 {
		return "mismatch"
	}
	if (c.QueueIDs != 0 && (c.QueueIDs != c.Rows || c.QueueOffsets != 1)) || p.Ambiguous != 0 || p.NoTrace != 0 || p.Rules != p.Packets || p.KernelPairs != p.Packets {
		return "uncertain"
	}
	if p.OriginalPairs != c.Original || p.ReplyPairs != c.Reply {
		return "mismatch"
	}
	// Shared headers only limit attribution to other hooks.
	if p.SharedTrace != 0 {
		return "linux_paired"
	}
	return "paired"
}

// Evicted is a persistent spool total, including pre-audit operation.
// Compare against the first observation of this collector run. Preserve
// the raw status and keep a new eviction visible for the rest of the run.
type auditWatch struct {
	segment traffic.AuditSegment
	evicted uint64
}

func (w *auditWatch) observe(st traffic.Status) (traffic.AuditSegment, uint64) {
	prior := w.segment
	if prior.Run != st.Run || prior.Window.First == 0 {
		w.evicted = st.Evicted
	}
	w.segment = traffic.AuditSegment{Run: st.Run, Window: st.AuditWindow}
	if st.Evicted < w.evicted {
		w.evicted = st.Evicted
	}
	return prior, st.Evicted - w.evicted
}

func (s *Server) sampleTraffic(ctx context.Context, c *traffic.ClickHouse, previous *auditWatch) (r auditSample) {
	r.At = time.Now().UnixMilli()
	r.State = "unavailable"
	var st traffic.Status
	if agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status", nil, &st) != nil {
		return
	}
	r.Run = st.Run
	w := st.AuditWindow
	if w.First == 0 || !st.Audit.Ready {
		r.State = "idle"
		return
	}
	// Freeze a snapshot for the next tick, even on a busy gateway whose
	// current segment never goes idle. Never reuse a previous collector run.
	prior, evictions := previous.observe(st)
	st.Evicted = evictions
	cutoff := r.At - 5000
	if st.Queued > 0 {
		cutoff = min(cutoff, st.Oldest-5000)
	}
	if w.MaxMS > cutoff {
		if prior.Run != st.Run || prior.Window.First == 0 || prior.Window.MaxMS > cutoff {
			r.State = "pending"
			return
		}
		w = prior.Window
	}
	r.State = "unavailable"
	check, e := c.CheckAudit(ctx, st.Run, w)
	if e != nil {
		return
	}
	r.Check = &check
	path, e := c.CheckPath(ctx, st.Run, w)
	if e != nil {
		return
	}
	r.Path = &path
	r.State = sampleState(st, check, path)
	// The oldest timestamp is a scheduling hint only. Out-of-order NFLOG
	// events may still be buffered. Do not report a provisional shortfall as loss.
	if r.State == "mismatch" && (st.Buffered > 0 || st.Queued > 0) && (check.Missing > 0 || path.MissingRule > 0 || path.RuleDeficit > 0) {
		r.State = "pending"
	}
	return
}

func (s *Server) watchTraffic(ctx context.Context) {
	m := s.traffic
	var previous auditWatch
	var destination *traffic.ClickHouse
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		m.mu.Lock()
		c, ready := m.client, m.initialized
		m.mu.Unlock()
		if c == nil || !ready || s.AgentSocket == "" {
			continue
		}
		op, cancel := context.WithTimeout(ctx, 27*time.Second)
		if destination != c {
			previous = auditWatch{}
			destination = c
		}
		result := s.sampleTraffic(op, c, &previous)
		cancel()
		m.mu.Lock()
		if m.client == c {
			m.recordSample(result)
		}
		m.mu.Unlock()
	}
}

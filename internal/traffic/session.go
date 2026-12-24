package traffic

import "container/list"

// Only the spool writer accesses these bindings. A connection close is
// still a single conntrack destroy event, with its original counters.
type sessionBinding struct {
	flow, rule, direction string
	revision              int64
}
type sessionLog struct {
	byFlow            map[string]*list.Element
	order             list.List
	previous, current []*Event
}

func (s *sessionLog) observe(e *Event) {
	if e.FlowID == "" || (!e.sessionStart && e.Kind != "destroy") {
		return
	}
	if prev := s.byFlow[e.FlowID]; prev != nil {
		v := s.order.Remove(prev).(sessionBinding)
		delete(s.byFlow, v.flow)
		if e.Kind == "destroy" {
			e.Rule, e.Revision, e.Direction, e.Action = v.rule, v.revision, v.direction, "accept"
		}
	}
	if !e.sessionStart {
		return
	}
	if s.byFlow == nil {
		s.byFlow = make(map[string]*list.Element)
	}
	if len(s.byFlow) >= 131072 {
		oldest := s.order.Remove(s.order.Front()).(sessionBinding)
		delete(s.byFlow, oldest.flow)
	}
	s.byFlow[e.FlowID] = s.order.PushBack(sessionBinding{e.FlowID, e.Rule, e.Direction, e.Revision})
}

// Conntrack and NFLOG use independent sockets. A short flow may close
// before its first NFLOG batch is delivered. Hold unmatched closes for
// one full writer tick, without blocking ingress or dropping excess rows.
const closeWindowLimit = 8192

func (s *sessionLog) deferClose(e *Event) bool {
	if e.Kind != "destroy" || e.FlowID == "" || s.byFlow[e.FlowID] != nil || len(s.current) >= closeWindowLimit {
		return false
	}
	s.current = append(s.current, e)
	return true
}

func (s *sessionLog) flush(batch []Event, closing bool) []Event {
	for _, e := range s.previous {
		s.observe(e)
		batch = append(batch, *e)
	}
	clear(s.previous)
	s.previous, s.current = s.current, s.previous[:0]
	if closing && len(s.previous) > 0 {
		return s.flush(batch, false)
	}
	return batch
}

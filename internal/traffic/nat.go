package traffic

// NFLOG reports a rule match before the terminal NAT expression. Conntrack
// publishes the final mapping on confirmation, on a separate netlink socket.
// The spool writer owns this short lookahead. Neither reader waits for the
// other. A full window or missing evidence must never suppress a rule hit.
const natWindowLimit = 16384

type natKey struct {
	flow, src, dst     string
	sport, dport, zone uint16
	proto              uint8
}

func keyFor(e *Event) natKey {
	return natKey{e.FlowID, e.Source, e.Destination, e.SourcePort, e.DestinationPort, e.Zone, e.Protocol}
}

type natWindow struct {
	flows map[natKey]*Event
	hits  []*Event
}

func (w *natWindow) index(k natKey, e *Event) {
	if w.flows == nil {
		w.flows = make(map[natKey]*Event)
	}
	if prev, ok := w.flows[k]; ok && prev != e {
		w.flows[k] = nil // ambiguous tuple, never take the latest by guess
	} else if len(w.flows) < 3*natWindowLimit {
		w.flows[k] = e
	}
}

func (w *natWindow) observe(e *Event) bool {
	if e.Direction == "nat" && e.Kind == "rule" && len(w.hits) < natWindowLimit {
		w.hits = append(w.hits, e)
		return true
	}
	if e.Kind != "new" || !e.NAT || e.ReplySource == "" || e.ReplyDestination == "" {
		return false
	}
	k := keyFor(e)
	if k.flow != "" {
		w.index(k, e)
		k.flow = ""
	}
	// Kernels without NFULA_CT provide only the captured packet. Accept a
	// unique complete TCP/UDP tuple, including post-DNAT on the hairpin leg.
	if (k.proto == 6 || k.proto == 17) && k.sport != 0 && k.dport != 0 {
		w.index(k, e)
		if k.dst != e.ReplySource || k.dport != e.ReplySourcePort {
			k.dst, k.dport = e.ReplySource, e.ReplySourcePort
			w.index(k, e)
		}
	}
	return false
}

type natJournal struct {
	older, previous, current natWindow
}

func (j *natJournal) resolve(hit *Event) {
	k := keyFor(hit)
	var a *Event
	for _, flows := range []map[natKey]*Event{j.older.flows, j.previous.flows, j.current.flows} {
		if candidate, found := flows[k]; found {
			if candidate == nil || a != nil {
				return
			}
			a = candidate
		}
	}
	if a == nil || a.At < hit.At-500 || a.At > hit.At+500 {
		return
	}
	// Show just this rule's change. For double NAT the destination is
	// already translated by the time the packet reaches postrouting.
	if hit.Action == "dnat" {
		if hit.Destination != a.Destination || hit.DestinationPort != a.DestinationPort ||
			(a.Destination == a.ReplySource && a.DestinationPort == a.ReplySourcePort) {
			return
		}
		hit.ReplyDestination, hit.ReplyDestinationPort = a.Source, a.SourcePort
	} else {
		if a.Source == a.ReplyDestination && a.SourcePort == a.ReplyDestinationPort {
			return
		}
		hit.Destination, hit.DestinationPort = a.ReplySource, a.ReplySourcePort
		hit.ReplyDestination, hit.ReplyDestinationPort = a.ReplyDestination, a.ReplyDestinationPort
	}
	hit.ReplySource, hit.ReplySourcePort = a.ReplySource, a.ReplySourcePort
	hit.FlowID, hit.NAT = a.FlowID, true
}

// On each writer tick release the previous hits after one full tick of
// lookahead. On shutdown resolve both windows before draining the spool.
func (j *natJournal) flush(batch []Event, closing bool) []Event {
	for _, hit := range j.previous.hits {
		j.resolve(hit)
		batch = append(batch, *hit)
	}
	if closing {
		for _, hit := range j.current.hits {
			j.resolve(hit)
			batch = append(batch, *hit)
		}
	}
	j.older, j.previous, j.current = natWindow{flows: j.previous.flows}, j.current, natWindow{}
	return batch
}

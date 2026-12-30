package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Receipt describes one confirmed INSERT flight, not all packets since boot.
type Receipt struct {
	Checks     int    `json:"checks"`
	Rows       int    `json:"rows"`
	Rules      int    `json:"rules"`
	VPP        int    `json:"vpp"`
	L7         int    `json:"l7"`
	Replay     bool   `json:"replay"`
	Resent     int    `json:"resent"`
	DurationMS int64  `json:"duration_ms"`
	At         int64  `json:"at_ms"`
	Original   uint64 `json:"original"`
	Reply      uint64 `json:"reply"`
	Parts      int    `json:"parts"`
	Windows    int    `json:"windows"`
}

type span struct {
	run string
	AuditWindow
	bits []byte
}

func (c *ClickHouse) LastReceipt() *Receipt { return c.receipt.Load() }

// Interleaved NFLOG, VPP and conntrack rows do not consume packet serials.
// Never bridge a rejected NFQUEUE batch, a restart or a real serial gap.
func collectSpans(b Bulk, decisions *decisionSet) ([]span, error) {
	if b.Count < 1 || b.Count > BulkSize || len(b.Body) > BulkBytes {
		return nil, errRow
	}
	var ids []string
	if b.Protected {
		ids = make([]string, 0, b.Count)
		// A protected flight verifies every row. Reuse its immutable buffer.
		decisions.data = b.Body
		decisions.offsets = make([]int, 1, b.Count+1)
	}
	var spans []span
	var current *span
	for range b.Count {
		raw := b.Body
		e, next, err := scanRow(raw, false, true)
		if err != nil {
			return nil, err
		}
		b.Body = next
		if e.Kind == "vpp" || b.Protected {
			if e.EventID == "" || e.At <= 0 {
				return nil, errRow
			}
			if b.Protected {
				ids = append(ids, e.EventID)
				decisions.add(&e, nil)
				decisions.offsets = append(decisions.offsets, len(decisions.data)-len(next))
			} else {
				decisions.add(&e, raw[:len(raw)-len(next)])
			}
			switch e.Kind {
			case "rule":
				decisions.rules++
			case "vpp":
				decisions.vpp++
			case "l7":
				decisions.l7++
			}
		}
		if e.Kind != "packet" {
			continue
		}
		if len(e.EventID) < 36 || e.EventID[32:35] != "-p-" || e.At <= 0 {
			return nil, errRow
		}
		run := e.EventID[:32]
		n, err := strconv.ParseUint(e.EventID[35:], 10, 63)
		if err != nil || n == 0 || e.EventID[35] == '0' {
			return nil, errRow
		}
		if current == nil || current.run != run || current.Last+1 != n {
			if !runPattern.MatchString(run) {
				return nil, errRow
			}
			spans = append(spans, span{run: run, AuditWindow: AuditWindow{First: n, MinMS: e.At}})
			current = &spans[len(spans)-1]
		}
		current.MinMS = min(current.MinMS, e.At)
		current.MaxMS = max(current.MaxMS, e.At)
		current.Last = n
		switch e.Direction {
		case "original":
			current.Original++
		case "reply":
			current.Reply++
			current.ReplySum += n & 0xffffffff
		default:
			return nil, errRow
		}
		if !b.Protected {
			current.bits = markDirection(current.bits, n-current.First, e.Direction == "reply")
		}
	}
	if len(b.Body) != 0 {
		return nil, errRow
	}
	// A single contiguous, canonical packet sequence is unique by
	// construction. Mixed flights and restarts still require an exact set.
	if b.Protected && (len(spans) != 1 || spans[0].Last-spans[0].First+1 != uint64(b.Count)) {
		seen := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			if _, ok := seen[id]; ok {
				return nil, errRow
			}
			seen[id] = struct{}{}
		}
	}
	return spans, nil
}

// A successful HTTP INSERT alone is not sufficient to release the FIFO.
// A retry uses the same frozen blocks, even when only the SELECT timed out.
func (c *ClickHouse) InsertParallel(ctx context.Context, b Bulk) error {
	if b.Replay && !b.Protected {
		return errRow
	}
	start := time.Now()
	var decisions decisionSet
	spans, err := collectSpans(b, &decisions)
	if err != nil {
		return err
	}
	w := &c.parallel
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(spans) == 0 && decisions.count == 0 && !b.Replay {
		return c.insertParts(ctx, b)
	}
	// A lost SELECT response must not resubmit a successful INSERT, even
	// after the ClickHouse deduplication window has advanced.
	key := sha256.Sum256(b.Body)

	if w.pending == nil || *w.pending != key {
		send := b
		w.pendingReplay = b.Replay || b.Protected && w.uncertain != nil && *w.uncertain == key
		w.pendingParts, w.pendingResent = 0, 0
		if w.pendingReplay {
			send, err = c.missingRows(ctx, b)
			if err != nil {
				return err
			}
			w.confirmed = nil
			w.pendingResent = send.Count
		}
		if send.Count > 0 {
			w.pendingParts = c.insertWidth(send)
			// Even a lost first INSERT response requires a read before retry.
			if b.Protected {
				w.uncertain = &key
			}
			var offsets []int
			if !w.pendingReplay {
				offsets = decisions.offsets
			}
			if err = c.insertIndexed(ctx, send, offsets); err != nil {
				return err
			}
		}
		w.uncertain = nil
		w.pending = &key
	}
	receipt := Receipt{Parts: w.pendingParts, Windows: len(spans), Rows: b.Count, Rules: decisions.rules, VPP: decisions.vpp, L7: decisions.l7, Replay: w.pendingReplay, Resent: w.pendingResent}
	for _, s := range spans {
		// One exact tuple per unique ID proves both sequence and direction.
		// Old agents still require the serial range query.
		if b.Protected {
			receipt.Original += s.Original
			receipt.Reply += s.Reply
			continue
		}
		s.Directions = directionHash(s.bits)
		v, err := c.CheckAudit(ctx, s.run, s.AuditWindow)
		if err != nil {
			return fmt.Errorf("сверка ClickHouse до ACK: %w", err)
		}
		if !v.Matched || !v.DirectionsMatch {
			return fmt.Errorf("ClickHouse не подтвердил пакеты %d–%d, отсутствует %d, повторов %d, направления совпали %t", s.First, s.Last, v.Missing, v.Duplicates, v.DirectionsMatch)
		}
		receipt.Original += v.Original
		receipt.Reply += v.Reply
	}
	if decisions.count > 0 {
		matched := false
		if b.Protected && c.native != nil && b.Count >= partRows && len(spans) == 1 && spans[0].Last-spans[0].First+1 == uint64(b.Count) {
			receipt.Checks++
			matched, err = c.rangeReceipt(ctx, spans[0], b, decisions.offsets)
			if err != nil {
				return err
			}
		}
		if !matched {
			var checks int
			checks, err = c.verifyFlight(ctx, &decisions, b.Protected)
			receipt.Checks += checks
		}
		if err != nil {
			if b.Protected && (w.pendingReplay || errors.Is(err, errIncompleteReceipt)) {
				w.uncertain = &key
				w.pending = nil
			}
			return err
		}
	}
	receipt.At = time.Now().UnixMilli()
	receipt.DurationMS = time.Since(start).Milliseconds()
	w.pending = nil
	if len(spans) > 0 {
		c.receipt.Store(&receipt)
	}
	return nil
}

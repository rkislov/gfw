package traffic

import (
	"bytes"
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
		seen := make(map[string]int, len(ids))
		for i, id := range ids {
			if _, ok := seen[id]; ok {
				return nil, errRow
			}
			seen[id] = i
		}
		if decisions.vpp == b.Count {
			decisions.vppRows = seen
		}
	}
	return spans, nil
}

// A successful HTTP INSERT alone is not sufficient to release the FIFO.
// A retry uses the same frozen blocks, even when only the SELECT timed out.
func (c *ClickHouse) InsertParallel(ctx context.Context, b Bulk) error {
	return c.insertParallel(ctx, b, nil)
}

// InsertJournal returns the digest of the exact WAL flight confirmed by
// ClickHouse. The caller cannot supply a digest or reuse one after a split.
func (c *ClickHouse) InsertJournal(ctx context.Context, b Bulk) ([32]byte, error) {
	var digest [32]byte
	if !b.Protected {
		return digest, errRow
	}
	err := c.insertParallel(ctx, b, &digest)
	return digest, err
}

func (c *ClickHouse) insertParallel(ctx context.Context, b Bulk, journal *[32]byte) error {
	if b.Replay && !b.Protected {
		return errRow
	}
	start := time.Now()
	decisions := decisionSet{economy: b.Mode == Economy}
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
		retry := b.Protected && w.uncertain != nil && *w.uncertain == key
		replay := b.Replay || retry
		// An INSERT with a lost response may still be running when the
		// recovery SELECT returns. Keep its exact block layout, even if the
		// delivery mode changed while we were waiting for that SELECT.
		var previousParts int
		if retry && (!w.pendingReplay || w.pendingResent == b.Count) {
			previousParts = w.pendingParts
		}
		if replay {
			send, err = c.missingRows(ctx, b)
			if err != nil {
				return err
			}
			if send.Count == b.Count && !bytes.Equal(send.Body, b.Body) {
				return errRow
			}
			w.confirmed = nil
		}
		// Do not discard the prior layout on a failed recovery SELECT.
		w.pendingReplay, w.pendingParts, w.pendingResent = replay, 0, 0
		if replay {
			w.pendingResent = send.Count
		}
		if send.Count > 0 {
			full := send.Count == b.Count
			send.Mode = b.Mode
			w.pendingParts = c.insertWidth(send)
			// Economy sends parts sequentially. A single Native block for
			// a complete, size-bounded VPP flight avoids extra parts, merges
			// and a second pass over every byte for per-part retry tokens.
			// Recovery still reads the actual missing set before resending.
			if b.Protected && full && c.native != nil && decisions.vpp == b.Count &&
				(previousParts == 1 || previousParts == 0 && b.Mode == Economy) {
				w.pendingParts = 1
			}
			// Even a lost first INSERT response requires a read before retry.
			if b.Protected {
				w.uncertain = &key
			}
			var offsets []int
			if full {
				offsets = decisions.offsets
			}
			// A single complete flight has the same deduplication token
			// as the eventual ACK. Each split or partial replay must hash
			// its own actual INSERT body.
			if b.Protected && full && w.pendingParts == 1 {
				err = c.insertHashedBulk(ctx, send, key)
			} else {
				err = c.insertIndexed(ctx, send, offsets)
			}
			if err != nil {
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
		} else if b.Protected && c.native != nil && decisions.vpp == b.Count && b.Count >= 512 {
			receipt.Checks++
			matched, err = c.vppReceipt(ctx, &decisions)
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
	if len(spans) > 0 || decisions.vpp > 0 {
		c.receipt.Store(&receipt)
	}
	if journal != nil {
		*journal = key
	}
	return nil
}

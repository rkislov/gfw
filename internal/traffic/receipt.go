package traffic

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
	"time"
)

// Receipt describes one confirmed INSERT flight, not all packets since boot.
type Receipt struct {
	At       int64  `json:"at_ms"`
	Original uint64 `json:"original"`
	Reply    uint64 `json:"reply"`
	Windows  int    `json:"windows"`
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
	var seen map[string]struct{}
	if b.Protected {
		seen = make(map[string]struct{}, b.Count)
	}
	var spans []span
	var current *span
	for range b.Count {
		e, next, err := scanRow(b.Body, false, true)
		if err != nil {
			return nil, err
		}
		b.Body = next
		if e.Kind == "vpp" || b.Protected {
			if e.EventID == "" || e.At <= 0 {
				return nil, errRow
			}
			if seen != nil {
				if _, exists := seen[e.EventID]; exists {
					return nil, errRow
				}
				seen[e.EventID] = struct{}{}
			}
			decisions.add(&e)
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
	return spans, nil
}

// A successful HTTP INSERT alone is not sufficient to release the FIFO.
// A retry uses the same frozen blocks, even when only the SELECT timed out.
func (c *ClickHouse) InsertParallel(ctx context.Context, b Bulk) error {
	if b.Replay && !b.Protected {
		return errRow
	}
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
		if b.Replay {
			send, err = c.missingRows(ctx, b)
			if err != nil {
				return err
			}
			w.confirmed = nil
		}
		if send.Count > 0 {
			if err = c.insertParts(ctx, send); err != nil {
				return err
			}
		}
		w.pending = &key
	}
	receipt := Receipt{Windows: len(spans)}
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
		if err := c.verifyDecisions(ctx, &decisions); err != nil {
			if b.Protected && b.Replay {
				w.pending = nil
			}
			return err
		}
	}
	receipt.At = time.Now().UnixMilli()
	w.pending = nil
	if len(spans) > 0 {
		c.receipt.Store(&receipt)
	}
	return nil
}

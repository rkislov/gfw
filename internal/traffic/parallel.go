package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
)

// The agent still has one FIFO and one ACK cursor. Only split complete,
// validated RowBinary rows. Retain the successful parts of a partial
// response for the next poll, without keeping the actual traffic in memory.
const partRows = 8192

type parallelWriter struct {
	mu        sync.Mutex
	confirmed map[[32]byte]bool
}

func (c *ClickHouse) InsertParallel(ctx context.Context, b Bulk) error {
	if b.Count < 1 || b.Count > BulkSize || len(b.Body) > BulkBytes {
		return errRow
	}
	if b.Count < 2*partRows {
		return c.InsertBulk(ctx, b)
	}
	w := &c.parallel
	w.mu.Lock()
	defer w.mu.Unlock()
	var parts []Bulk
	for b.Count >= partRows {
		data := b.Body
		for range partRows {
			_, tail, err := parseRow(b.Body, false)
			if err != nil {
				return err
			}
			b.Body = tail
		}
		parts = append(parts, Bulk{Body: data[:len(data)-len(b.Body)], Count: partRows})
		b.Count -= partRows
	}
	tail := b.Body
	for range b.Count {
		_, rest, err := parseRow(tail, false)
		if err != nil {
			return err
		}
		tail = rest
	}
	if len(tail) != 0 {
		return errRow
	}
	var wg sync.WaitGroup
	issues := make([]error, len(parts))
	keys := make([][32]byte, len(parts))
	for i, part := range parts {
		key := sha256.Sum256(part.Body)
		keys[i] = key
		if !w.confirmed[key] {
			wg.Go(func() { issues[i] = c.InsertBulk(ctx, part) })
		}
	}
	wg.Wait()
	w.confirmed = make(map[[32]byte]bool, len(parts))
	for i, key := range keys {
		if issues[i] == nil {
			w.confirmed[key] = true
		}
	}
	if err := errors.Join(issues...); err != nil {
		return err
	}
	// A growing backlog can change the tail length on retry. Submit that
	// variable part last, after all fixed-size parts have succeeded.
	if b.Count > 0 {
		if err := c.InsertBulk(ctx, b); err != nil {
			return err
		}
	}
	w.confirmed = nil
	return nil
}

package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"sort"
	"sync"
)

// The agent still has one FIFO and one ACK cursor. Only split complete,
// validated RowBinary rows. Retain the successful parts of a partial
// response for the next poll, without keeping the actual traffic in memory.
const partRows = 8192

// Limit the number of concurrent requests even for very wide rows.
func partCount(b Bulk) int {
	n := (b.Count + partRows - 1) / partRows
	if !b.Protected {
		if b.Count < 2*partRows {
			return 1
		}
		return n
	}
	return max(1, min(b.Count, 4, max(n, (len(b.Body)+(4<<20)-1)/(4<<20))))
}

// Reduce part creation on a local Native writer. Keep wide, mixed
// flights parallel and the boundaries of ordinary retries unchanged.
func (c *ClickHouse) insertWidth(b Bulk) int {
	if b.Protected && c.native != nil && b.Count > 0 {
		return min(4, b.Count, max((b.Count+16383)/16384, (len(b.Body)+(4<<20)-1)/(4<<20)))
	}
	return partCount(b)
}

type parallelWriter struct {
	mu                          sync.Mutex
	pending, uncertain          *[32]byte
	pendingParts, pendingResent int
	pendingReplay               bool
	confirmed                   map[[32]byte]bool
}

func (c *ClickHouse) insertParts(ctx context.Context, b Bulk) error {
	return c.insertIndexed(ctx, b, nil)
}

func (c *ClickHouse) insertIndexed(ctx context.Context, b Bulk, offsets []int) error {
	// Protected flights are frozen. Balance large/wide rows across at
	// most four connections. Ordinary growing FIFO prefixes keep exact
	// fixed boundaries so a retry cannot repackage a committed part.
	capParts := c.insertWidth(b)
	rows := partRows
	if b.Protected {
		n := capParts
		rows = (b.Count + n - 1) / n
	}
	if b.Count < 2*rows && (!b.Protected || b.Count <= rows) {
		return c.InsertBulk(ctx, b)
	}
	w := &c.parallel
	var parts []Bulk
	if offsets != nil && (len(offsets) != b.Count+1 || offsets[0] != 0 || offsets[b.Count] != len(b.Body)) {
		return errRow
	}
	pos := 0
	for b.Count >= rows || b.Protected && b.Count > 0 {
		n := min(rows, b.Count)
		// Wide mixed flights skew badly by row count. Split at the nearest
		// complete row boundary, keeping the same FIFO and a single ACK.
		if b.Protected && offsets != nil && len(parts) < capParts-1 {
			left := capParts - len(parts)
			target := offsets[pos] + len(b.Body)/left
			n = 1 + sort.Search(b.Count-left, func(i int) bool { return offsets[pos+i+1] >= target })
		} else if b.Protected && offsets != nil {
			n = b.Count
		}
		data := b.Body
		if offsets != nil {
			b.Body = b.Body[offsets[pos+n]-offsets[pos]:]
			pos += n
		} else {
			for range n {
				_, tail, err := parseRow(b.Body, false)
				if err != nil {
					return err
				}
				b.Body = tail
			}
		}
		parts = append(parts, Bulk{Body: data[:len(data)-len(b.Body)], Count: n})
		b.Count -= n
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
	// Protected retries query missing rows from ClickHouse. Do not retain
	// per-part hashes or reuse unrelated acknowledgements across flights.
	if b.Protected {
		for i, part := range parts {
			if b.Mode == Economy {
				issues[i] = c.InsertBulk(ctx, part)
			} else {
				wg.Go(func() { issues[i] = c.InsertBulk(ctx, part) })
			}
		}
		wg.Wait()
		return errors.Join(issues...)
	}
	keys := make([][32]byte, len(parts))
	for i, part := range parts {
		key := sha256.Sum256(part.Body)
		keys[i] = key
		if !w.confirmed[key] {
			if b.Mode == Economy {
				issues[i] = c.InsertBulk(ctx, part)
			} else {
				wg.Go(func() { issues[i] = c.InsertBulk(ctx, part) })
			}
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

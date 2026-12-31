package l7

import (
	"context"
	"errors"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

type auditBurst struct {
	ids    []uint32
	events []traffic.Event
	n      int
}

// Never wait for new packets. Only the previous burst's WAL and verdicts
// can block here, and they must finish even during a socket handoff.
// The second nonblocking drain appends to the same buffer, in FIFO order.
const auditRefillWindow = 250 * time.Microsecond

func (b *auditBurst) canRead(ctx context.Context, until time.Time) bool {
	return b.n < len(b.events) && (until.IsZero() || ctx.Err() == nil && time.Now().Before(until))
}

func (b *auditBurst) gather(ctx context.Context, previous <-chan error, receive func(*auditBurst, time.Time) error) error {
	b.n = 0
	err := receive(b, time.Time{})
	if b.n == 0 || previous == nil {
		return err
	}
	if prevErr := <-previous; err != nil || prevErr != nil {
		return errors.Join(err, prevErr)
	}
	if b.n == len(b.events) || ctx.Err() != nil {
		return nil
	}
	return receive(b, time.Now().Add(auditRefillWindow))
}

// Keep one burst for the reader and one for the WAL writer. The reader
// already stops at a quarter of the queue, so larger arrays just hold
// unused GC roots on every lane.
func auditBuffers(depth uint32) (buffers [2]auditBurst) {
	n := min(4096, int(depth)/4)
	for i := range buffers {
		buffers[i].events = make([]traffic.Event, n)
		buffers[i].ids = make([]uint32, n)
	}
	return buffers
}

// Annotate in the owned slot. Taking the address of a temporary event
// instead forces one heap allocation per packet even with a nil callback.
func (b *auditBurst) put(i int, id uint32, e traffic.Event, annotate func(*traffic.Event)) {
	b.ids[i], b.events[i] = id, e
	if annotate != nil {
		annotate(&b.events[i])
	}
}

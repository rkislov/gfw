package traffic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

const MaxPacketLanes = 8

// PacketLanes shares the parent's device, boot, namespace and directory
// lock, but never its writer, sequence, export flight or receipt. Open
// immediately after Open and close after stopping receivers and exporters,
// before releasing the parent. All spools share a single configured budget.
type PacketLanes struct {
	budget            journalBudget
	mode              atomic.Value  // queue mode inherited from the parent
	slots             chan struct{} // bounds simultaneous exports in economy mode
	Queues            []*Collector
	egress, alternate *Collector
	parent            *Collector
}

func (c *Collector) OpenPacketLanes(count int) (*PacketLanes, error) {
	if count < 2 || count > MaxPacketLanes || c.owner == nil || !runPattern.MatchString(c.run) || c.AuditReady() {
		return nil, errors.New("invalid packet lane configuration")
	}
	set := &PacketLanes{parent: c, slots: make(chan struct{}, 2)}
	if !c.openingLanes.CompareAndSwap(false, true) {
		return nil, errors.New("packet lanes already open")
	}
	var inactive int64
	// Never strand unacknowledged packets when reducing the queue count.
	for i := 0; i <= MaxPacketLanes+1; i++ {
		dir := journalDir(c.walDir, i)
		if i >= count && i < MaxPacketLanes {
			bytes, err := inactiveAllocation(dir)
			if err != nil {
				return nil, errors.Join(err, set.Close())
			}
			inactive += bytes
			continue
		}
		// Keep draining the second output WAL even after a downsize.
		if i == MaxPacketLanes+1 && count < 4 {
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				continue
			}
		}
		if err := checkJournalDir(dir); err != nil {
			return nil, errors.Join(err, set.Close())
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, errors.Join(err, set.Close())
		}
		db, reader, err := openSpool(filepath.Join(dir, "spool.db"))
		if err != nil {
			return nil, errors.Join(err, set.Close())
		}
		// The shared 120-bit prefix lets CheckLanePath include neighbouring
		// packet IDs and the parent's rule and VPP observations.
		q := &Collector{dataReady: make(chan struct{}, 1), deliverySet: set, inlineLane: true, db: db, reader: reader, device: c.device, boot: c.boot, namespace: c.namespace, run: fmt.Sprintf("%s%02x", c.run[:30], i+1), spaceChanged: make(chan struct{}, 1)}
		if q.run == c.run {
			q.run = c.run[:30] + "00"
		}
		if i == MaxPacketLanes {
			set.egress = q
		} else if i == MaxPacketLanes+1 {
			set.alternate = q
		} else {
			set.Queues = append(set.Queues, q)
		}
		if err = q.prepareWAL(i < MaxPacketLanes); err != nil {
			return nil, errors.Join(err, set.Close())
		}
		if err = q.initFiles(dir); err != nil {
			return nil, errors.Join(err, set.Close())
		}
		if c.async != nil {
			q.startAsync(c.async.budget)
		}
	}
	if err := set.activate(inactive); err != nil {
		return nil, errors.Join(err, set.Close())
	}
	return set, nil
}

// Writers includes the VPP output WAL. Its event IDs belong to the
// parent run, but its disk commits never queue behind NFLOG ingestion.
func (s *PacketLanes) Writers() []*Collector {
	writers := append([]*Collector(nil), s.Queues...)
	if s.egress != nil {
		writers = append(writers, s.egress)
	}
	if s.alternate != nil {
		writers = append(writers, s.alternate)
	}
	return writers
}
func (s *PacketLanes) Close() error {
	s.parent.journals.Lock()
	defer s.parent.journals.Unlock()
	err := stopAsyncWriters(s.Writers()...)
	s.parent.publish.Lock()
	s.parent.lanes.CompareAndSwap(s, nil)
	s.parent.publish.Unlock()
	defer s.parent.openingLanes.Store(false)
	for _, q := range s.Writers() {
		for _, stmt := range q.statements {
			err = errors.Join(err, stmt.Close())
		}
		err = errors.Join(err, q.reader.Close(), q.db.Close())
	}
	return err
}

// DrainPackets uses one ClickHouse writer per WAL. An uncertain INSERT
// keeps its protected cursor across both retries and process restarts.
func (c *Collector) DrainPackets(ctx context.Context, d Destination) error {
	db := Connect(d)
	defer db.Close()
	var delay time.Duration
	retry := 250 * time.Millisecond
	for ctx.Err() == nil {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		b, retryable, err := c.drainPacketBatch(ctx, db)
		if err != nil {
			if !retryable || ctx.Err() != nil {
				return errors.Join(ctx.Err(), err)
			}
			// The bytes remain pinned on disk, even across a restart. A
			// backoff must not hold either a slot or the in-memory batch.
			delay, retry = retry, min(retry*2, 4*time.Second)
			continue
		}
		retry = 250 * time.Millisecond
		delay = b.DeliveryDelay()
		if b.Count == 0 && c.dataReady != nil {
			// A second reader can consume a signal. Bound that exceptional
			// wait without continuously polling idle output WALs.
			c.WaitForWrite(ctx, 30*time.Second)
			delay = min(delay, 50*time.Millisecond)
		}
	}
	return ctx.Err()
}

// The shared budget covers materialisation, insertion and verification. Idle
// lanes and backoff hold no tokens. Only ClickHouse errors may be retried
// here. An export or local ACK failure stops the lane for investigation.
func (c *Collector) drainPacketBatch(ctx context.Context, db *ClickHouse) (Bulk, bool, error) {
	if set := c.deliverySet; set != nil && set.mode.Load() == Economy {
		select {
		case <-ctx.Done():
			return Bulk{}, false, ctx.Err()
		case set.slots <- struct{}{}:
			defer func() { <-set.slots }()
		}
	}
	started := time.Now()
	b, err := c.ExportBulk(ctx)
	if err != nil || b.Count == 0 {
		return Bulk{Mode: b.Mode}, false, err
	}
	if !b.Protected {
		return Bulk{}, false, errors.New("unprotected packet lane")
	}
	if err = db.InsertParallel(ctx, b); err != nil {
		return Bulk{}, true, err
	}
	if err = c.Ack(ctx, b.Cursor); err != nil {
		return Bulk{}, false, err
	}
	c.times.export.record(started, b.Count)
	b.Body = nil
	return b, false, nil
}

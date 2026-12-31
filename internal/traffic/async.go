package traffic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
	"unsafe"
)

// AsyncStats accounts for the shared RAM budget across all WALs. Queued
// includes rows currently being written. Saved means WAL commit, not export.
type AsyncStats struct {
	Limit        uint64 `json:"limit"` // bytes
	Bytes        uint64 `json:"bytes"`
	PeakBytes    uint64 `json:"peak_bytes"`
	Accepted     uint64 `json:"accepted"`
	Queued       uint64 `json:"queued"`
	Peak         uint64 `json:"peak"`
	Saved        uint64 `json:"saved"`
	ForwardSaved uint64 `json:"forward_saved"`
	VPPSaved     uint64 `json:"vpp_saved"`
	OtherSaved   uint64 `json:"other_saved"`
	Lost         uint64 `json:"lost"`
	Failures     uint64 `json:"failures"`
}

type asyncBudget struct {
	sync.Mutex
	stats AsyncStats
	// Idle VPP buffers share the budget across all writers. Admission
	// always takes precedence over caching, including on another WAL.
	// Two egress writers can each retain a merged burst and four inputs
	// plus one spare. No entry exceeds burstBatch rows.
	idle      [12]*asyncBatch
	used      int
	idleBytes uint64
}

func newAsyncBudget() *asyncBudget {
	mib, err := strconv.ParseUint(os.Getenv("GFW_AUDIT_ASYNC_MIB"), 10, 32)
	if err != nil || mib < 1 || mib > 4096 {
		mib = 256
	}
	return &asyncBudget{stats: AsyncStats{Limit: mib << 20}}
}

func (c *Collector) AsyncAuditStats() *AsyncStats {
	if c.async == nil {
		return nil
	}
	b := c.async.budget
	b.Lock()
	s := b.stats
	b.Unlock()
	return &s
}

type asyncBatch struct {
	next         *asyncBatch
	rows         []Event
	counters     []asyncCounters
	last         uint64 // FORWARD serial only
	size         uint64
	singleWorker bool
}

// Exact capacities keep the original per-row accounting valid for reused
// arrays. Once borrowed the batch belongs to one producer or writer only.
// Caller holds the budget lock.
func (b *asyncBudget) borrow(n int) *asyncBatch {
	for i := b.used - 1; i >= 0; i-- {
		job := b.idle[i]
		if len(job.rows) == n {
			b.used--
			b.idle[i] = b.idle[b.used]
			b.idle[b.used] = nil
			b.idleBytes -= job.size
			return job
		}
	}
	return nil
}

func (b *asyncBudget) trim() {
	for b.idleBytes > b.stats.Limit-b.stats.Bytes {
		b.used--
		b.idleBytes -= b.idle[b.used].size
		b.idle[b.used] = nil
	}
}

// Keep the full admission charge, even though no strings remain. Caller
// clears references before taking the shared budget lock.
func (b *asyncBudget) recycle(job *asyncBatch) {
	if len(job.rows) > burstBatch || job.size > b.stats.Limit-b.stats.Bytes {
		return
	}
	// Rotate past old frame sizes when the traffic pattern changes.
	if b.used == len(b.idle) {
		b.idleBytes -= b.idle[0].size
		copy(b.idle[:], b.idle[1:])
		b.used--
	}
	job.next = nil
	b.idle[b.used] = job
	b.used++
	b.idleBytes += job.size
	b.trim()
}

type asyncCounters struct {
	bytes, packets, replyBytes, replyPackets uint64
	ordinal                                  uint8
}

// Charge all retained string data, the two backing arrays, queue bookkeeping
// and per-event allocation overhead before taking ownership of a batch.
func asyncSize(rows []Event) uint64 {
	n := uint64(unsafe.Sizeof(asyncBatch{})) + uint64(len(rows))*uint64(unsafe.Sizeof(Event{})+unsafe.Sizeof(asyncCounters{})+128)
	for i := range rows {
		e := &rows[i]
		n += uint64(len(e.PacketID) + len(e.PacketCandidate) + len(e.Trace) + len(e.EventID) + len(e.Device) + len(e.Boot) + len(e.Namespace) + len(e.Kind) + len(e.Master) + len(e.User) + len(e.Application) + len(e.Category) + len(e.Group) + len(e.L7Action) + len(e.FlowID) + len(e.SourceCountry) + len(e.Source) + len(e.Destination) + len(e.ReplySource) + len(e.ReplyDestination) + len(e.RuleName) + len(e.Rule) + len(e.Action) + len(e.Direction))
	}
	return n
}

// Ring and netlink receivers may immediately reuse their Event and counter
// storage. Only immutable strings can safely stay shared after admission.
func ownEvents(owned []Event, counters []asyncCounters, rows []Event) {
	copy(owned, rows)
	for i := range owned {
		e, v := &owned[i], &counters[i]
		if e.Bytes != nil {
			v.bytes = *e.Bytes
			e.Bytes = &v.bytes
		}
		if e.Packets != nil {
			v.packets = *e.Packets
			e.Packets = &v.packets
		}
		if e.ReplyBytes != nil {
			v.replyBytes = *e.ReplyBytes
			e.ReplyBytes = &v.replyBytes
		}
		if e.ReplyPackets != nil {
			v.replyPackets = *e.ReplyPackets
			e.ReplyPackets = &v.replyPackets
		}
		if e.L7Ordinal != nil {
			v.ordinal = *e.L7Ordinal
			e.L7Ordinal = &v.ordinal
		}
	}
}

func newAsyncBatch(n int) *asyncBatch {
	return &asyncBatch{rows: make([]Event, n), counters: make([]asyncCounters, n)}
}

type asyncWriter struct {
	c           *Collector
	budget      *asyncBudget
	mu          sync.Mutex
	head, tail  *asyncBatch
	waitingRows int
	stopping    bool
	wake, done  chan struct{}
	cancel      context.CancelFunc
	err         error // read only after done
}

func (c *Collector) startAsync(b *asyncBudget) {
	ctx, cancel := context.WithCancel(context.Background())
	a := &asyncWriter{c: c, budget: b, wake: make(chan struct{}, 1), done: make(chan struct{}), cancel: cancel}
	c.async = a
	go a.write(ctx)
}

func (a *asyncWriter) signal() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

type asyncPart struct {
	rows []Event
	size uint64
	job  *asyncBatch
}

// writeVPP can collect one window from each socket. Their sum can exceed
// even an empty WAL at minimum capacity. Keep complete worker windows
// together, but put a hard upper bound on every transaction. If a single
// worker spans an entire burst (e.g. overlapping sockets), use a multiple
// of the full ring size as the fallback boundary.
func splitVPPWindows(rows []Event) []asyncPart {
	var parts []asyncPart
	for len(rows) > burstBatch {
		n := burstBatch
		for n > 0 && rows[n-1].worker == rows[n].worker {
			n--
		}
		if n == 0 {
			const window = ringSlots * ringRows
			n = burstBatch / window * window
		}
		parts = append(parts, asyncPart{rows: rows[:n]})
		rows = rows[n:]
	}
	return append(parts, asyncPart{rows: rows})
}

// In opt-in async mode a logging outage must not change the ACL verdict.
// A full queue discards the newest whole batch and never evicts older rows.
func (a *asyncWriter) enqueue(rows []Event, last uint64) error {
	parts := []asyncPart{{rows: rows}}
	if len(rows) > burstBatch && rows[0].Kind == "vpp" {
		parts = splitVPPWindows(rows)
	}
	// Reserve every part in one decision, including its queue metadata.
	var size uint64
	for i := range parts {
		parts[i].size = asyncSize(parts[i].rows)
		size += parts[i].size
	}
	n := uint64(len(rows))
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.budget
	b.Lock()
	s := &b.stats
	if a.stopping || size > s.Limit-s.Bytes {
		s.Lost += n
		b.Unlock()
		a.c.lost.Add(n)
		if a.stopping {
			return context.Canceled
		}
		return nil
	}
	s.Bytes += size
	s.Queued += n
	s.Accepted += n
	s.Peak = max(s.Peak, s.Queued)
	s.PeakBytes = max(s.PeakBytes, s.Bytes)
	if rows[0].Kind == "vpp" {
		for i := range parts {
			parts[i].job = b.borrow(len(parts[i].rows))
		}
	}
	b.trim()
	b.Unlock()
	empty := a.tail == nil
	for _, part := range parts {
		a.link(part, last)
	}
	a.waitingRows += len(rows)
	if empty || (a.waitingRows >= normalBatch && a.waitingRows-len(rows) < normalBatch) {
		a.signal()
	}
	return nil
}

// Called with the queue lock held, so neither another producer nor the WAL
// writer can observe a partially admitted VPP batch.
func (a *asyncWriter) link(part asyncPart, last uint64) {
	rows, job := part.rows, part.job
	if job == nil {
		job = newAsyncBatch(len(rows))
	}
	job.size, job.last, job.singleWorker = part.size, last, false
	ownEvents(job.rows, job.counters, rows)
	if a.c.workerWAL && rows[0].Kind == "vpp" {
		job.singleWorker = true
		for i := 1; i < len(rows); i++ {
			if rows[i].worker != rows[0].worker {
				job.singleWorker = false
				break
			}
		}
	}
	if a.tail == nil {
		a.head = job
	} else {
		a.tail.next = job
	}
	a.tail = job
}

// Combine adjacent waiting batches without introducing a timer. Never merge
// different WAL formats or bridge a hole in the packet sequence.
func (a *asyncWriter) take() (*asyncBatch, bool) {
	a.mu.Lock()
	head := a.head
	if head == nil {
		stop := a.stopping
		a.mu.Unlock()
		return nil, stop
	}
	end := head
	n := len(head.rows)
	for next := end.next; next != nil; next = end.next {
		if n+len(next.rows) > burstBatch || head.rows[0].Kind != next.rows[0].Kind {
			break
		}
		if (end.last != 0 || next.last != 0) && end.last+uint64(len(next.rows)) != next.last {
			break
		}
		// Worker changes force new WAL blocks. Preserve the upper bound
		// enforced by prepareWorkers even for interleaved single-row frames.
		if a.c.workerWAL && head.rows[0].Kind == "vpp" && (!head.singleWorker || !next.singleWorker || head.rows[0].worker != next.rows[0].worker) {
			break
		}
		n += len(next.rows)
		end = next
	}
	a.head = end.next
	a.waitingRows -= n
	end.next = nil
	if a.head == nil {
		a.tail = nil
	}
	a.mu.Unlock()
	if head != end {
		if head.rows[0].Kind == "vpp" {
			return a.mergeVPP(head, n), false
		}
		all := make([]Event, 0, n)
		var size uint64
		for job := head; job != nil; job = job.next {
			all = append(all, job.rows...)
			size += job.size
		}
		head = &asyncBatch{rows: all, size: size, last: end.last}
	}
	return head, false
}

func (a *asyncWriter) mergeVPP(head *asyncBatch, n int) *asyncBatch {
	b := a.budget
	b.Lock()
	all := b.borrow(n)
	b.Unlock()
	if all == nil {
		all = newAsyncBatch(n)
	}
	// Transfer all ownership before returning the original slices. A WAL
	// retry can then use the merged data while new frames reuse their slots.
	all.size = 0
	offset := 0
	for job := head; job != nil; job = job.next {
		end := offset + len(job.rows)
		ownEvents(all.rows[offset:end], all.counters[offset:end], job.rows)
		clear(job.rows)
		offset = end
		all.size += job.size
		all.last = job.last
	}
	b.Lock()
	for job := head; job != nil; {
		next := job.next
		b.recycle(job)
		job = next
	}
	b.Unlock()
	return all
}

// In economy mode amortise FULL commits for a hot asynchronous VPP lane.
// The first write is immediate. Count disk time against the interval and
// never delay a full block, shutdown or a queue under memory pressure.
func (a *asyncWriter) groupVPP(ctx context.Context, until time.Time) {
	if time.Until(until) <= 0 {
		return
	}
	a.mu.Lock()
	if a.stopping || a.waitingRows == 0 || a.waitingRows >= normalBatch || a.head.rows[0].Kind != "vpp" {
		a.mu.Unlock()
		return
	}
	a.budget.Lock()
	pressure := a.budget.stats.Bytes >= a.budget.stats.Limit/2
	a.budget.Unlock()
	// Consume the first admission signal under the queue lock, before
	// allowing a producer to signal that the block has filled.
	select {
	case <-a.wake:
	default:
	}
	a.mu.Unlock()
	if pressure {
		return
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	case <-a.wake:
	}
}

func (a *asyncWriter) write(ctx context.Context) {
	defer close(a.done)
	defer a.cancel()
	var groupUntil time.Time
	for {
		if !groupUntil.IsZero() {
			a.groupVPP(ctx, groupUntil)
		}
		job, stop := a.take()
		if stop {
			return
		}
		if job == nil {
			<-a.wake
			continue
		}
		groupUntil = time.Time{}
		if len(job.rows) < normalBatch && job.rows[0].Kind == "vpp" && a.c.deliverySet != nil && a.c.deliverySet.mode.Load() == Economy {
			groupUntil = time.Now().Add(6 * time.Millisecond)
		}
		err := a.writeOne(ctx, job.rows)
		if err == nil && job.last != 0 {
			var orig, reply uint64
			for i := range job.rows {
				switch job.rows[i].Direction {
				case "original":
					orig++
				case "reply":
					reply++
				}
			}
			a.c.recordPackets(job.last, job.rows, orig, reply)
		}
		a.complete(job, err)
	}
}

func (a *asyncWriter) complete(job *asyncBatch, err error) {
	n := uint64(len(job.rows))
	kind := job.rows[0].Kind
	if kind == "vpp" {
		clear(job.rows)
	}
	b := a.budget
	b.Lock()
	s := &b.stats
	s.Bytes -= job.size
	s.Queued -= n
	if err != nil {
		s.Lost += n
		a.c.lost.Add(n)
		if a.err == nil {
			a.err = fmt.Errorf("async WAL %s: %w", a.c.run, err)
		}
	} else {
		s.Saved += n
		switch kind {
		case "packet":
			s.ForwardSaved += n
		case "vpp":
			s.VPPSaved += n
		default:
			s.OtherSaved += n
		}
	}
	if kind == "vpp" {
		b.recycle(job)
	}
	b.Unlock()
}

func (a *asyncWriter) writeOne(ctx context.Context, rows []Event) error {
	pause := 10 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := a.c.appendWAL(ctx, rows, true)
		a.c.note(spoolIssue, err)
		if err == nil {
			return nil
		}
		a.c.retries.Add(1)
		a.budget.Lock()
		a.budget.stats.Failures++
		a.budget.Unlock()
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-a.c.spaceChanged:
		case <-time.After(pause):
			pause = min(pause*2, 500*time.Millisecond)
		}
	}
}

// DrainAsync waits for all admitted events, including the NFLOG front buffer.
// Stop producers first for a stable boundary. Expiry never clears the queue.
func (c *Collector) DrainAsync(ctx context.Context) error {
	if c.async == nil {
		return nil
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for c.buffered.Load() > 0 || c.AsyncAuditStats().Queued > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}

// All WALs share one shutdown deadline. Keep the databases open until the
// last worker exits, also on cancellation or a permanent storage failure.
func stopAsyncWriters(writers ...*Collector) error {
	var active []*asyncWriter
	for _, c := range writers {
		if a := c.async; a != nil {
			a.mu.Lock()
			a.stopping = true
			a.mu.Unlock()
			a.signal()
			active = append(active, a)
		}
	}
	if len(active) == 0 {
		return nil
	}
	timer := time.AfterFunc(10*time.Second, func() {
		for _, a := range active {
			a.cancel()
		}
	})
	defer timer.Stop()
	var err error
	for _, a := range active {
		<-a.done
		err = errors.Join(err, a.err)
	}
	return err
}

package traffic

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// WorkerStats counts durable egress observations. Denied is a subset of LAN + WAN.
type WorkerStats struct {
	LAN    uint64 `json:"lan"`
	WAN    uint64 `json:"wan"`
	Denied uint64 `json:"denied"`
}
type HookCounts struct {
	Before uint64 `json:"before"`
	After  uint64 `json:"after"`
}

type AuditStats struct {
	Queues      int         `json:"queues,omitempty"`
	Hooks       *HookCounts `json:"hooks,omitempty"`
	QueueSeen   uint64      `json:"queue_seen"`
	QueueBreaks uint64      `json:"queue_breaks"`
	QueueLast   uint64      `json:"queue_last_plus_one"`
	GSO         uint64      `json:"gso"`

	Reloadable    bool                `json:"reloadable,omitempty"`
	Reloads       uint64              `json:"reloads"`
	RingFrames    uint64              `json:"ring_frames"`
	RingRows      uint64              `json:"ring_rows"`
	Rebinds       uint64              `json:"rebinds"`
	WorkerDetails map[int]WorkerStats `json:"worker_details,omitempty"`
	VPPDenied     uint64              `json:"vpp_denied"`
	Workers       map[int]uint64      `json:"workers,omitempty"`
	VPPEgress     uint64              `json:"vpp_egress"`
	VPPErrors     uint64              `json:"vpp_errors"`
	Original      uint64              `json:"original"`
	Reply         uint64              `json:"reply"`
	Batches       uint64              `json:"batches"`
	Ready         bool                `json:"ready"`
	Committed     uint64              `json:"committed"`
	Rejected      uint64              `json:"rejected"`
	Errors        uint64              `json:"errors"`
	KernelDrops   uint64              `json:"kernel_drops"`
}
type auditState struct {
	// Owned by the sole NFQUEUE reader until it exits.
	lastKernel, lastUser                   uint32
	queueSeen, queueBreaks, queueLast, gso atomic.Uint64

	reloads                                    atomic.Uint64
	ringFrames, ringRows                       atomic.Uint64
	rebinds                                    atomic.Uint64
	vppDenied                                  atomic.Uint64
	workers, lan, denied                       [33]atomic.Uint64
	commitMu                                   sync.Mutex
	ledger                                     auditLedger
	vppSerial, vppCommitted, vppErrors         atomic.Uint64
	original, reply, batches                   atomic.Uint64
	ready                                      atomic.Bool
	serial, committed, rejected, errors, drops atomic.Uint64
}

// ObserveQueueID runs on the sole queue reader before any decode or WAL
// rejection. A discontinuity is evidence of a sequence break, not a loss count.
func (c *Collector) ObserveQueueID(id uint32, gso bool) uint64 {
	a := &c.audit
	prev := a.queueLast.Swap(uint64(id) + 1)
	if prev != 0 && uint32(prev) != id {
		a.queueBreaks.Add(1)
	}
	a.queueSeen.Add(1)
	if gso {
		a.gso.Add(1)
	}
	return uint64(id) + 1
}

func (c *Collector) SetAuditReady(ready bool) { c.audit.ready.Store(ready) }
func (c *Collector) AuditReady() bool {
	if c == nil {
		return false
	}
	if set := c.lanes.Load(); set != nil {
		for _, q := range set.Queues {
			if !q.audit.ready.Load() {
				return false
			}
		}
		return true
	}
	return c.audit.ready.Load()
}
func (c *Collector) AuditRebound() {
	c.audit.lastKernel, c.audit.lastUser = 0, 0
	c.audit.queueLast.Store(0)
	c.audit.rebinds.Add(1)
}
func (c *Collector) AuditError()    { c.audit.errors.Add(1) }
func (c *Collector) AuditRejected() { c.audit.rejected.Add(1) }
func (c *Collector) SampleAuditDrops(kernel, user uint32) {
	a := &c.audit
	a.drops.Add(uint64(kernel-a.lastKernel) + uint64(user-a.lastUser))
	a.lastKernel, a.lastUser = kernel, user
}
func (c *Collector) PacketAuditStats() AuditStats {
	a := &c.audit
	var workers map[int]uint64
	var details map[int]WorkerStats
	for i := range a.workers {
		if n := a.workers[i].Load(); n > 0 {
			if workers == nil {
				workers = map[int]uint64{}
				details = map[int]WorkerStats{}
			}
			workers[i] = n
			lan := min(a.lan[i].Load(), n)
			details[i] = WorkerStats{LAN: lan, WAN: n - lan, Denied: min(n, a.denied[i].Load())}
		}
	}
	s := AuditStats{QueueSeen: a.queueSeen.Load(), QueueBreaks: a.queueBreaks.Load(), QueueLast: a.queueLast.Load(), GSO: a.gso.Load(), Reloadable: c.handoff != nil, Reloads: a.reloads.Load(), RingFrames: a.ringFrames.Load(), RingRows: a.ringRows.Load(), Rebinds: a.rebinds.Load(), WorkerDetails: details, Workers: workers, VPPDenied: a.vppDenied.Load(), VPPEgress: a.vppCommitted.Load(), VPPErrors: a.vppErrors.Load(), Ready: c.AuditReady(), Committed: a.committed.Load(), Rejected: a.rejected.Load(), Errors: a.errors.Load(), KernelDrops: a.drops.Load(), Original: a.original.Load(), Reply: a.reply.Load(), Batches: a.batches.Load()}
	if set := c.lanes.Load(); set != nil {
		s.Queues = len(set.Queues)
		s.Reloadable = false
		for _, q := range set.Queues {
			v := q.PacketAuditStats()
			s.QueueSeen += v.QueueSeen
			s.QueueBreaks += v.QueueBreaks
			s.GSO += v.GSO
			s.Committed += v.Committed
			s.Original += v.Original
			s.Reply += v.Reply
			s.Rejected += v.Rejected
			s.Errors += v.Errors
			s.KernelDrops += v.KernelDrops
			s.Batches += v.Batches
			s.Rebinds += v.Rebinds
		}
	}
	return s
}
func (c *Collector) CommitPackets(ctx context.Context, batch []Event) error {
	if len(batch) == 0 {
		return nil
	}
	c.audit.commitMu.Lock()
	defer c.audit.commitMu.Unlock()
	var original, reply uint64
	last := c.audit.serial.Add(uint64(len(batch)))
	var ids strings.Builder
	var digits [20]byte
	ids.Grow(len(batch) * (len(c.run) + len("-p-") + len(strconv.AppendUint(digits[:0], last, 10))))
	for i := range batch {
		e := &batch[i]
		// NFLOG dates the verdict by the packet's kernel timeval. A full
		// queue can delay the userspace observation by several seconds.
		// Align the WAL, ledger and exported row before computing bounds.
		if e.KernelUS >= 1000 && e.KernelUS < (1<<33)*1_000_000 {
			e.At = e.KernelUS / 1000
		}
		switch e.Direction {
		case "reply":
			reply++
		case "original":
			original++
		}
		e.Kind, e.Action = "packet", "observed"
		e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
		offset := ids.Len()
		ids.WriteString(c.run)
		ids.WriteString("-p-")
		ids.Write(strconv.AppendUint(digits[:0], last-uint64(len(batch)-1-i), 10))
		e.EventID = ids.String()[offset:]
	}
	if c.async != nil {
		return c.async.enqueue(batch, last)
	}
	if err := c.appendBatch(ctx, batch, true); err != nil {
		c.audit.rejected.Add(uint64(len(batch)))
		return err
	}
	c.recordPackets(last, batch, original, reply)
	return nil
}

func (c *Collector) recordPackets(last uint64, batch []Event, original, reply uint64) {
	c.audit.ledger.record(last, batch)
	c.audit.original.Add(original)
	c.audit.reply.Add(reply)
	c.audit.batches.Add(1)
	c.audit.committed.Add(uint64(len(batch)))
}

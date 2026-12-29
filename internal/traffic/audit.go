package traffic

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
)

// Audit rows bypass the best-effort ingress ring. Only a committed block
// authorises the kernel to continue to the firewall.
type AuditStats struct {
	VPPDenied   uint64         `json:"vpp_denied"`
	Workers     map[int]uint64 `json:"workers,omitempty"`
	VPPEgress   uint64         `json:"vpp_egress"`
	VPPErrors   uint64         `json:"vpp_errors"`
	Original    uint64         `json:"original"`
	Reply       uint64         `json:"reply"`
	Batches     uint64         `json:"batches"`
	Ready       bool           `json:"ready"`
	Committed   uint64         `json:"committed"`
	Rejected    uint64         `json:"rejected"`
	Errors      uint64         `json:"errors"`
	KernelDrops uint64         `json:"kernel_drops"`
}
type auditState struct {
	vppDenied                                  atomic.Uint64
	workers                                    [33]atomic.Uint64
	commitMu                                   sync.Mutex
	ledger                                     auditLedger
	vppSerial, vppCommitted, vppErrors         atomic.Uint64
	original, reply, batches                   atomic.Uint64
	ready                                      atomic.Bool
	serial, committed, rejected, errors, drops atomic.Uint64
}

func (c *Collector) SetAuditReady(ready bool) { c.audit.ready.Store(ready) }
func (c *Collector) AuditReady() bool         { return c != nil && c.audit.ready.Load() }
func (c *Collector) AuditError()              { c.audit.errors.Add(1) }
func (c *Collector) AuditRejected()           { c.audit.rejected.Add(1) }
func (c *Collector) AuditDrops(n uint64)      { c.audit.drops.Add(n) }
func (c *Collector) PacketAuditStats() AuditStats {
	a := &c.audit
	var workers map[int]uint64
	for i := range a.workers {
		if n := a.workers[i].Load(); n > 0 {
			if workers == nil {
				workers = map[int]uint64{}
			}
			workers[i] = n
		}
	}
	return AuditStats{Workers: workers, VPPDenied: a.vppDenied.Load(), VPPEgress: a.vppCommitted.Load(), VPPErrors: a.vppErrors.Load(), Ready: a.ready.Load(), Committed: a.committed.Load(), Rejected: a.rejected.Load(), Errors: a.errors.Load(), KernelDrops: a.drops.Load(), Original: a.original.Load(), Reply: a.reply.Load(), Batches: a.batches.Load()}
}
func (c *Collector) CommitPackets(ctx context.Context, batch []Event) error {
	if len(batch) == 0 {
		return nil
	}
	c.audit.commitMu.Lock()
	defer c.audit.commitMu.Unlock()
	var original, reply uint64
	last := c.audit.serial.Add(uint64(len(batch)))
	for i := range batch {
		e := &batch[i]
		switch e.Direction {
		case "reply":
			reply++
		case "original":
			original++
		}
		e.Kind, e.Action = "packet", "observed"
		e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
		e.EventID = c.run + "-p-" + strconv.FormatUint(last-uint64(len(batch)-1-i), 10)
	}
	if err := c.appendBatch(ctx, batch, true); err != nil {
		c.audit.rejected.Add(uint64(len(batch)))
		return err
	}
	c.audit.ledger.record(last, batch)
	c.audit.original.Add(original)
	c.audit.reply.Add(reply)
	c.audit.batches.Add(1)
	c.audit.committed.Add(uint64(len(batch)))
	return nil
}

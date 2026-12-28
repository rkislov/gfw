package traffic

import (
	"context"
	"strconv"
	"sync/atomic"
)

// Audit rows bypass the best-effort ingress ring. Only a committed block
// authorises the kernel to continue to the firewall.
type AuditStats struct {
	Ready       bool   `json:"ready"`
	Committed   uint64 `json:"committed"`
	Rejected    uint64 `json:"rejected"`
	Errors      uint64 `json:"errors"`
	KernelDrops uint64 `json:"kernel_drops"`
}
type auditState struct {
	ready                                      atomic.Bool
	serial, committed, rejected, errors, drops atomic.Uint64
}

func (c *Collector) SetAuditReady(ready bool) { c.audit.ready.Store(ready) }
func (c *Collector) AuditReady() bool         { return c != nil && c.audit.ready.Load() }
func (c *Collector) AuditError()              { c.audit.errors.Add(1) }
func (c *Collector) AuditRejected()           { c.audit.rejected.Add(1) }
func (c *Collector) AuditDrops(n uint64)      { c.audit.drops.Store(n) }
func (c *Collector) auditStats() AuditStats {
	a := &c.audit
	return AuditStats{a.ready.Load(), a.committed.Load(), a.rejected.Load(), a.errors.Load(), a.drops.Load()}
}
func (c *Collector) CommitPackets(ctx context.Context, batch []Event) error {
	for i := range batch {
		e := &batch[i]
		e.Kind, e.Action = "packet", "observed"
		e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
		e.EventID = c.run + "-p-" + strconv.FormatUint(c.audit.serial.Add(1), 10)
	}
	if err := c.appendBatch(ctx, batch, true); err != nil {
		c.audit.rejected.Add(uint64(len(batch)))
		return err
	}
	c.audit.committed.Add(uint64(len(batch)))
	return nil
}

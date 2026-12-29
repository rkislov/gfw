package traffic

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestHandoffState(t *testing.T) {
	h := &socketHandoff{PID: os.Getpid(), Run: strings.Repeat("a", 32), Owner: 4, Queue: -1, CT: -1, Log: -1}
	if h.validate() == nil {
		t.Fatal("accepted missing sockets")
	}
	if _, err := OpenService(t.TempDir(), "{}"); err == nil {
		t.Fatal("cold start with corrupt inherited state")
	}
	c := &Collector{handoff: h}
	if c.CanReload() || c.KeepAuditFD(3) {
		t.Fatal("inactive queue")
	}
	c.SetAuditReady(true)
	c.nflog.Store(true)
	c.conntrack.Store(true)
	if !c.CanReload() {
		t.Fatal("healthy collector")
	}
	c.buffered.Store(normalBatch)
	if c.CanReload() {
		t.Fatal("busy collector")
	}
	h.saving.Store(true)
	if !c.KeepAuditFD(3) || c.TakeAuditFD() != 3 || c.TakeAuditFD() != -1 {
		t.Fatal("descriptor ownership")
	}
}

func TestHandoffLedger(t *testing.T) {
	h := &socketHandoff{Run: strings.Repeat("b", 32), Serial: auditSpan + 9, Reloads: 3}
	h.Previous = AuditWindow{First: 1, Last: auditSpan, Original: auditSpan, MinMS: 10, MaxMS: 11}
	h.Current = AuditWindow{First: auditSpan + 1, Last: h.Serial, Original: 8, Reply: 1, MinMS: 11, MaxMS: 12, ReplySum: h.Serial}
	h.PrevBits = make([]byte, auditSpan/8)
	h.Bits = []byte{0, 1}
	raw, err := json.Marshal(h)
	if err != nil || len(raw) > 64000 {
		t.Fatal(err, len(raw))
	}
	c := &Collector{handoff: &socketHandoff{}}
	if err = json.Unmarshal(raw, c.handoff); err != nil {
		t.Fatal(err)
	}
	c.restoreHandoff()
	c.audit.ledger.record(h.Serial+1, []Event{{Direction: "reply", At: 13}})
	w := c.audit.ledger.snapshot()
	if w.First != 1 || w.Last != h.Serial+1 || w.Reply != 2 || w.Directions != directionHash(append(h.PrevBits, 0, 3)) || c.audit.reloads.Load() != 3 {
		t.Fatal(w)
	}
	if !validBits(h.Current, h.Bits) || validBits(h.Current, h.Bits[:1]) || validBits(AuditWindow{First: 1, Last: auditSpan + 1}, h.PrevBits) {
		t.Fatal("invalid bitmap size")
	}
}

func TestHandoffDropCounters(t *testing.T) {
	c := &Collector{handoff: &socketHandoff{Run: strings.Repeat("a", 32), LastKernel: ^uint32(0), LastUser: 3, Stats: AuditStats{KernelDrops: 1<<32 + 9}}}
	c.restoreHandoff()
	c.SampleAuditDrops(1, 4) // two kernel drops across wrap, one userspace drop
	c.SampleAuditDrops(1, 4)
	c.AuditRebound()
	c.SampleAuditDrops(1, 1)
	if n := c.PacketAuditStats().KernelDrops; n != 1<<32+14 {
		t.Fatal(n)
	}
}

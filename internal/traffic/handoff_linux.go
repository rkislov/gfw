package traffic

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Only the dedicated Linux collector participates. The three netlink readers
// relinquish their sockets at batch boundaries, before the writer is drained.
// No second reader, bind, unbind or packet verdict is involved in exec.
type socketHandoff struct {
	saving                atomic.Bool
	Queue, Log, CT, Owner int
	PID                   int
	LastKernel, LastUser  uint32
	LogSeq                uint32
	Seen, WithCT          bool
	Snapshot              snapshotState

	Run                        string
	Serial, NF, Conn, L7       uint64
	Lost, Overflow, Invalid    uint64
	NFLoss, CTLoss, Incomplete uint64
	Reloads                    uint64
	Stats                      AuditStats
	Previous, Current          AuditWindow
	PrevBits, Bits             []byte
}

func (c *Collector) TakeAuditFD() int {
	if c.handoff == nil {
		return -1
	}
	fd := c.handoff.Queue
	c.handoff.Queue = -1
	return fd
}

func (c *Collector) KeepAuditFD(fd int) bool {
	if c.handoff == nil || !c.handoff.saving.Load() {
		return false
	}
	c.handoff.Queue = fd
	return true
}

func OpenService(dir, state string) (*Collector, error) {
	h := &socketHandoff{Queue: -1, Log: -1, CT: -1}
	var owner *os.File
	if state != "" {
		if err := json.Unmarshal([]byte(state), h); err != nil {
			return nil, err
		}
		if err := h.validate(); err != nil {
			return nil, err
		}
		lock := filepath.Join(dir, "collector.lock")
		owner = os.NewFile(uintptr(h.Owner), lock)
		st, err := owner.Stat()
		target, e := os.Stat(lock)
		if err != nil || e != nil || !st.Mode().IsRegular() || !os.SameFile(st, target) {
			owner.Close()
			return nil, errors.New("invalid collector lock")
		}
		for _, fd := range []int{h.Queue, h.Log, h.CT, h.Owner} {
			unix.CloseOnExec(fd)
		}
	}
	return openCollector(dir, h, owner)
}

func (h *socketHandoff) validate() error {
	if h.PID != os.Getpid() || !runPattern.MatchString(h.Run) || h.Stats.Committed != h.Stats.Original+h.Stats.Reply || h.Serial < h.Stats.Committed {
		return errors.New("invalid collector handoff")
	}
	if h.Owner < 3 || !validBits(h.Previous, h.PrevBits) || !validBits(h.Current, h.Bits) || h.Current.Last > h.Serial {
		return errors.New("invalid collector ledger")
	}
	seen := map[uint32]bool{}
	for _, fd := range []int{h.Queue, h.Log, h.CT} {
		addr, err := unix.Getsockname(fd)
		nl, ok := addr.(*unix.SockaddrNetlink)
		proto, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if fd < 3 || err != nil || e != nil || proto != unix.NETLINK_NETFILTER || !ok || nl.Pid == 0 || seen[nl.Pid] || (fd == h.CT) != (nl.Groups == 7) {
			return errors.New("invalid netfilter socket handoff")
		}
		seen[nl.Pid] = true
	}
	return nil
}

func validBits(w AuditWindow, bits []byte) bool {
	if w.First == 0 {
		return w == (AuditWindow{}) && len(bits) == 0
	}
	return w.Last >= w.First && w.Last-w.First < auditSpan && uint64(len(bits)) == (w.Last-w.First)/8+1
}
func (c *Collector) restoreHandoff() {
	h := c.handoff
	if h == nil || h.Run == "" {
		return
	}
	c.run = h.Run
	c.nflogReceived, c.conntrackReceived, c.l7Received, c.overflow = h.NF, h.Conn, h.L7, h.Overflow
	c.incompleteSnapshots.Store(h.Incomplete)
	c.nflogLoss.Store(h.NFLoss)
	c.conntrackLoss.Store(h.CTLoss)
	c.lost.Store(h.Lost)
	c.nflogInvalid.Store(h.Invalid)
	a, s := &c.audit, h.Stats
	a.ledger.previous, a.ledger.current = h.Previous, h.Current
	a.ledger.prevBits, a.ledger.bits = h.PrevBits, h.Bits
	a.serial.Store(h.Serial)
	a.queueSeen.Store(s.QueueSeen)
	a.queueBreaks.Store(s.QueueBreaks)
	a.queueLast.Store(s.QueueLast)
	a.gso.Store(s.GSO)
	a.committed.Store(s.Committed)
	a.original.Store(s.Original)
	a.reply.Store(s.Reply)
	a.errors.Store(s.Errors)
	a.rejected.Store(s.Rejected)
	a.batches.Store(s.Batches)
	a.rebinds.Store(s.Rebinds)
	a.reloads.Store(h.Reloads)
	// Resume the delta on the same socket, including any drops during exec.
	a.lastKernel, a.lastUser = h.LastKernel, h.LastUser
	a.drops.Store(s.KernelDrops)
}

func (c *Collector) CanReload() bool {
	return c.handoff != nil && c.lanes.Load() == nil && c.AuditReady() && c.nflog.Load() && c.conntrack.Load() && c.buffered.Load() < normalBatch
}

// CloseForExec consumes the collector, including on error. Any failure must
// terminate the service, so systemd can recover under the normal startup path.
func (c *Collector) CloseForExec(stop func()) (string, error) {
	h := c.handoff
	if h == nil || c.lanes.Load() != nil || !h.saving.CompareAndSwap(false, true) {
		return "", errors.New("invalid reload")
	}
	// Keep the same open file description locked throughout exec.
	owner, dupErr := unix.FcntlInt(c.owner.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	stop()
	if err := c.Close(); err != nil {
		return "", err
	}
	if dupErr != nil {
		return "", dupErr
	}
	h.Owner = owner
	l := &c.audit.ledger
	h.Previous, h.Current = l.previous, l.current
	h.PrevBits, h.Bits = l.prevBits, l.bits
	h.Run = c.run
	h.PID = os.Getpid()
	h.NF, h.Conn, h.L7, h.Overflow = c.nflogReceived, c.conntrackReceived, c.l7Received, c.overflow
	h.NFLoss, h.CTLoss, h.Lost, h.Invalid = c.nflogLoss.Load(), c.conntrackLoss.Load(), c.lost.Load(), c.nflogInvalid.Load()
	h.Incomplete = c.incompleteSnapshots.Load()
	h.Serial = c.audit.serial.Load()
	h.Stats = c.PacketAuditStats()
	h.LastKernel, h.LastUser = c.audit.lastKernel, c.audit.lastUser
	h.Reloads = c.audit.reloads.Load() + 1
	if err := h.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	for _, fd := range []int{h.Queue, h.Log, h.CT, h.Owner} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			return "", err
		}
	}
	return string(raw), nil
}

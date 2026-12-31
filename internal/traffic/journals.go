package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// JournalWriters returns a snapshot in export order. Writer 0 always owns
// the original spool and its configuration. Stop readers before closing lanes.
func (c *Collector) JournalWriters() []*Collector {
	w := []*Collector{c}
	if s := c.lanes.Load(); s != nil {
		w = append(w, s.Writers()...)
	}
	return w
}

func (c *Collector) journalSet() *PacketLanes {
	if c.deliverySet != nil {
		return c.deliverySet
	}
	return c.lanes.Load()
}

func journalDir(root string, i int) string {
	switch i {
	case MaxPacketLanes:
		return filepath.Join(root, "vpp-egress")
	case MaxPacketLanes + 1:
		return filepath.Join(root, "vpp-egress-odd")
	}
	return filepath.Join(root, fmt.Sprintf("packet-lane-%d", i))
}

// Never create a fresh, empty database on top of residual packet files.
func checkJournalDir(dir string) error {
	if d, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	} else if !d.IsDir() {
		return fmt.Errorf("invalid traffic WAL directory %s", dir)
	}
	info, err := os.Lstat(filepath.Join(dir, "spool.db"))
	if err == nil {
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("invalid traffic WAL in %s", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if len(files) != 0 {
		return fmt.Errorf("missing traffic WAL database in %s", dir)
	}
	return err
}

// Inspect old cursors read-only. In particular do not migrate or create
// tables in an abandoned directory just to check that it is drained.
func inactiveAllocation(dir string) (int64, error) {
	if err := checkJournalDir(dir); err != nil {
		return 0, err
	}
	path, err := filepath.Abs(filepath.Join(dir, "spool.db"))
	if err != nil {
		return 0, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(2500)"}
	reader, err := sql.Open("sqlite", u.String())
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	var pending bool
	var bytes int64
	if err := reader.QueryRow(`SELECT EXISTS(SELECT 1 FROM spool)
 OR EXISTS(SELECT 1 FROM export_flight) OR EXISTS(SELECT 1 FROM packet_files),
 page_size*page_count FROM pragma_page_size,pragma_page_count`).Scan(&pending, &bytes); err != nil {
		return 0, err
	}
	if pending {
		return 0, fmt.Errorf("undrained packet WAL in %s: restart with previous queue count and drain before reducing it", dir)
	}
	return bytes, nil
}

// CheckSingleWAL is called at startup under the directory owner's lock. Do
// not silently abandon a flight, including an output WAL from a previous run.
func (c *Collector) CheckSingleWAL() error {
	c.journals.Lock()
	defer c.journals.Unlock()
	if c.owner == nil || c.openingLanes.Load() {
		return errors.New("single traffic WAL needs the parent lock and no active lanes")
	}
	var inactive int64
	for i := 0; i <= MaxPacketLanes+1; i++ {
		n, err := inactiveAllocation(journalDir(c.walDir, i))
		if err != nil {
			return err
		}
		inactive += n
	}
	c.publish.Lock()
	c.inactiveDisk = inactive
	c.publish.Unlock()
	return nil
}

const journalSizeSQL = "SELECT " + queueSize + ",page_size*page_count+" + fileBytes + " FROM pragma_page_size,pragma_page_count"

type journalUsage struct {
	rows  int
	bytes int64
}

// The budget is global. Writers share all space beyond their small reserves.
// The mutex only protects integer accounting, never SQLite,
// fsync, ClickHouse or the receipt. publish serializes updates to ONE spool.
type journalBudget struct {
	mu          sync.Mutex
	limit, used journalUsage
	writers     []*Collector
}

func (b *journalBudget) limits() journalUsage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit
}

func (b *journalBudget) update(c *Collector, next journalUsage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used.rows += next.rows - c.usage.rows
	b.used.bytes += next.bytes - c.usage.bytes
	c.usage = next
}

// An ACK frees pages only inside that writer's SQLite file. Protect room
// for a normal burst on every other writer before allowing the busiest file
// to grow. Never run VACUUM on the live packet path. Called with b.mu held.
const journalReserve = 2 << 20

func (b *journalBudget) allowance(c *Collector) int64 {
	free := b.limit.bytes - b.used.bytes
	if free < 0 {
		return 0
	}
	var missing int64
	for _, w := range b.writers {
		missing += max(0, journalReserve-w.usage.bytes)
	}
	own := max(0, journalReserve-c.usage.bytes)
	if missing > free {
		// Old databases or a reduced quota can leave less than the
		// nominal reserves. Existing pages are still reusable.
		return c.usage.bytes + free*own/missing
	}
	return c.usage.bytes + free - (missing - own)
}

// Reserve before committing. ACKs release their credit only after commit.
func (b *journalBudget) reserve(c *Collector, next journalUsage) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	rows := b.used.rows + next.rows - c.usage.rows
	bytes := b.used.bytes + next.bytes - c.usage.bytes
	if rows > b.limit.rows || bytes > b.limit.bytes || next.bytes > b.allowance(c) {
		return false
	}
	b.used = journalUsage{rows, bytes}
	c.usage = next
	return true
}

// On an ambiguous commit trust the persisted cursor, not the error code.
// Keep the larger reservation until recovery if the database is unreadable.
func (b *journalBudget) recover(c *Collector) {
	var size journalUsage
	if err := c.reader.QueryRow(journalSizeSQL).Scan(&size.rows, &size.bytes); err == nil {
		b.update(c, size)
	}
}

func (s *PacketLanes) activate(inactive int64) error {
	c := s.parent
	c.journals.Lock()
	defer c.journals.Unlock()
	c.publish.Lock()
	defer c.publish.Unlock()
	writers := s.Writers()
	db := c.reader
	if c.reader != nil {
		writers = append(writers, c)
	} else {
		db = writers[0].reader
	}
	var mode string
	if err := db.QueryRow("SELECT capacity,limit_mib*1048576,mode FROM queue_config,queue_disk,queue_delivery").Scan(&s.budget.limit.rows, &s.budget.limit.bytes, &mode); err != nil {
		return err
	}
	s.mode.Store(mode)
	s.budget.writers = writers
	s.budget.used.bytes = inactive
	for _, w := range writers {
		var n journalUsage
		if err := w.reader.QueryRow(journalSizeSQL).Scan(&n.rows, &n.bytes); err != nil {
			return err
		}
		w.usage = n
		s.budget.used.rows += n.rows
		s.budget.used.bytes += n.bytes
	}
	// Older independent WALs may already exceed the combined budget. They
	// remain readable and ACKable but block new writes until there is room.
	c.inactiveDisk = inactive
	c.lanes.Store(s)
	return nil
}

func (s *PacketLanes) notifySpace() {
	s.parent.notifySpace()
	for _, w := range s.Queues {
		w.notifySpace()
	}
	if s.egress != nil {
		s.egress.notifySpace()
	}
	if s.alternate != nil {
		s.alternate.notifySpace()
	}
}

func (c *Collector) recordJournalRate(writes, acks, payload int64) {
	now := time.Now()
	c.rates.add(now, writes, acks, payload)
	c.confirmed.Add(uint64(acks))
	if set := c.deliverySet; set != nil {
		set.parent.rates.add(now, writes, acks, payload)
		set.parent.confirmed.Add(uint64(acks))
	}
}

type JournalStatus struct {
	Writer      int         `json:"writer"`
	Run         string      `json:"run"`
	AuditWindow AuditWindow `json:"audit_window"`
	Queued      int         `json:"queued"`
}

func (c *Collector) addJournalStatus(ctx context.Context, s *Status, writer int) error {
	var child Status
	if err := c.journalStatus(ctx, &child); err != nil {
		return err
	}
	s.Journals = append(s.Journals, JournalStatus{Writer: writer, Run: c.run, AuditWindow: c.audit.ledger.snapshot(), Queued: child.Queued})
	s.Queued += child.Queued
	s.FlightRows += child.FlightRows
	s.DiskUsedBytes += child.DiskUsedBytes
	s.DiskAllocatedBytes += child.DiskAllocatedBytes
	s.Evicted += child.Evicted
	s.Lost += c.lost.Load()
	s.WriteRetries += c.retries.Load()
	if child.Oldest > 0 && (s.Oldest == 0 || child.Oldest < s.Oldest) {
		s.Oldest = child.Oldest
	}
	for worker, d := range child.WorkerQueues {
		if s.WorkerQueues == nil {
			s.WorkerQueues = make(map[int]WorkerDepth)
		}
		v := s.WorkerQueues[worker]
		s.WorkerQueues[worker] = WorkerDepth{Rows: v.Rows + d.Rows, Bytes: v.Bytes + d.Bytes}
	}
	return nil
}

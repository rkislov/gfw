package traffic

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const spoolSchema = `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=2500;
	PRAGMA journal_size_limit=25165824; PRAGMA wal_autocheckpoint=4096;
	CREATE TABLE IF NOT EXISTS spool(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, body BLOB NOT NULL,n INTEGER NOT NULL DEFAULT 1);
	CREATE TABLE IF NOT EXISTS audit_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), protected_until INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS writer_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), last_event TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS totals(id INTEGER PRIMARY KEY CHECK(id=1), evicted INTEGER NOT NULL);
	INSERT OR IGNORE INTO totals VALUES(1,0);
` + queueSchema + deliverySchema + segmentSchema + fileSchema

const (
	// Reserve pointers only. Event payloads live until the writer consumes them.
	burstCapacity = 1 << 17
	normalBatch   = 512
	burstBatch    = 4096
	// Allow several idle polling intervals for the exporter to catch up.
	exportGrace = 5 * time.Second
)

var errAwaitExport = errors.New("waiting for traffic ACK")

type Collector struct {
	async        *asyncWriter
	scratch      atomic.Pointer[walScratch]
	statements   walStatements
	journals     sync.RWMutex // lifecycle and status of child WALs
	publish      sync.Mutex   // this WAL only, from transaction to quota settlement
	inactiveDisk int64        // SQLite allocations left by drained writers
	usage        journalUsage // protected by the shared journal budget
	times        auditTimings
	dataReady    chan struct{}
	deliverySet  *PacketLanes
	lanes        atomic.Pointer[PacketLanes]
	openingLanes atomic.Bool
	inlineLane   bool
	handoff      *socketHandoff
	owner        *os.File
	walDir       string
	segmented    bool
	workerWAL    bool

	conntrackLoss, nflogLoss                     atomic.Uint64
	exportMu                                     sync.Mutex
	audit                                        auditState
	portal                                       atomic.Pointer[portalUsers]
	history                                      queueHistory
	confirmed                                    atomic.Uint64
	rates                                        queueRates
	db, reader                                   *sql.DB
	cancelWriter                                 context.CancelFunc
	spaceChanged, draining                       chan struct{}
	allowEviction                                bool   // writer only, after a stalled exporter
	peak, overflow                               uint64 // guarded by mu
	writerErr                                    error
	queue                                        chan *Event
	stop                                         context.CancelFunc
	sources, writer                              sync.WaitGroup
	lost                                         atomic.Uint64
	nflogInvalid                                 atomic.Uint64
	retries                                      atomic.Uint64
	buffered                                     atomic.Int64
	incompleteSnapshots                          atomic.Uint64
	conntrack                                    atomic.Bool
	nflog                                        atomic.Bool
	nflogConntrack                               atomic.Bool
	mu                                           sync.Mutex
	issues                                       [3]string
	conntrackReceived, nflogReceived, l7Received uint64
	device, boot, namespace, run                 string
}

func deviceID(dir string) (string, error) {
	path := filepath.Join(dir, "device-id")
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 {
			return "", errors.New("invalid traffic device ID")
		}
		return string(b), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	value := hex.EncodeToString(id[:])
	return value, os.WriteFile(path, []byte(value), 0600)
}

func Open(dir string) (*Collector, error) { return openCollector(dir, nil, nil) }
func openCollector(dir string, handoff *socketHandoff, owner *os.File) (*Collector, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	var err error
	if owner == nil {
		owner, err = os.OpenFile(filepath.Join(dir, "collector.lock"), os.O_CREATE|os.O_RDWR, 0600)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if owner != nil {
			owner.Close()
		}
	}()
	if err = syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	device, err := deviceID(dir)
	if err != nil {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	var run [16]byte
	if _, err = rand.Read(run[:]); err != nil {
		return nil, err
	}
	db, reader, err := openSpool(filepath.Join(dir, "spool.db"))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Collector{db: db, reader: reader, queue: make(chan *Event, burstCapacity), stop: cancel, device: device, boot: strings.TrimSpace(string(boot)), namespace: ns, run: hex.EncodeToString(run[:])}
	if err = c.initFiles(dir); err != nil {
		cancel()
		reader.Close()
		db.Close()
		return nil, err
	}
	c.handoff = handoff
	c.restoreHandoff()
	c.startWriter()
	c.owner, owner = owner, nil
	c.startSources(ctx)
	return c, nil
}

// Peek and health probes use a read-only WAL connection. Reading or decoding
// a ClickHouse batch must not occupy the only SQLite writer connection.
func openSpool(path string) (*sql.DB, *sql.DB, error) {
	filename, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	u := url.URL{Scheme: "file", Path: filename, RawQuery: "_pragma=busy_timeout(2500)&_pragma=synchronous(FULL)&_pragma=cache_size(-8192)&_pragma=wal_autocheckpoint(4096)&_pragma=journal_size_limit(25165824)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(spoolSchema); err == nil {
		err = migrateQueue(db)
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	u.RawQuery = "mode=ro&_pragma=busy_timeout(2500)"
	reader, err := sql.Open("sqlite", u.String())
	if err == nil {
		reader.SetMaxOpenConns(2)
		err = reader.Ping()
		if err != nil {
			reader.Close()
		}
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return db, reader, nil
}

func (c *Collector) startWriter() {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelWriter = cancel
	c.spaceChanged = make(chan struct{}, 1)
	c.dataReady = make(chan struct{}, 1)
	c.draining = make(chan struct{})
	if os.Getenv("GFW_AUDIT_ASYNC") == "1" {
		c.startAsync(newAsyncBudget())
	}
	c.rates.started = time.Now()
	c.writer.Add(2)
	go c.recordHistory(ctx)
	go c.write(ctx)
}

// WaitForNFLOG prevents a new strict queue from releasing traffic before
// the kernel has acknowledged the matching rule log subscription.
func (c *Collector) WaitForNFLOG(ctx context.Context) error {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for !c.nflog.Load() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func (c *Collector) Close() error {
	c.stop()
	c.sources.Wait()
	close(c.draining)
	close(c.queue)
	// Give queued events their own drain window after the netlink readers exit.
	timer := time.AfterFunc(20*time.Second, c.cancelWriter)
	defer timer.Stop()
	c.writer.Wait()
	c.cancelWriter()
	if c.owner != nil {
		defer c.owner.Close()
	}
	// Keep the shared quota and decision protection in force until the
	// last buffered NFLOG event is durable, even after NFQUEUE is stopped.
	var lanesErr error
	asyncErr := stopAsyncWriters(c.JournalWriters()...)
	if set := c.lanes.Load(); set != nil {
		lanesErr = set.Close()
	}
	return errors.Join(c.writerErr, asyncErr, lanesErr, c.reader.Close(), c.db.Close())
}

const (
	spoolIssue = iota
	conntrackIssue
	nflogIssue
)

func (c *Collector) note(component int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.issues[component] = ""
	if err != nil {
		c.issues[component] = [...]string{"SQLite", "conntrack", "NFLOG"}[component] + ": " + err.Error()
	}
}

// The reader hands ownership to the writer. Never recycle objects held
// by either correlation window (deferred closes and NAT tuples).
var ingressEvents = sync.Pool{New: func() any { return new(Event) }}

func recycleIngress(e *Event) {
	*e = Event{}
	ingressEvents.Put(e)
}
func (c *Collector) enqueue(e Event) {
	item := ingressEvents.Get().(*Event)
	e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
	// Snapshot both input counters at the same sequence boundary as the event ID.
	c.mu.Lock()
	if e.Kind == "l7" {
		c.l7Received++
	} else if e.Kind == "rule" {
		c.nflogReceived++
	} else {
		c.conntrackReceived++
	}
	e.EventID = c.run + "-" + strconv.FormatUint(c.nflogReceived+c.conntrackReceived+c.l7Received, 10)
	*item = e
	pending := c.buffered.Add(1)
	select {
	case c.queue <- item:
		c.peak = max(c.peak, uint64(pending))
	default:
		recycleIngress(item)
		c.buffered.Add(-1)
		c.overflow++
		c.lost.Add(1)
	}
	c.mu.Unlock()
}

// The writer owns this batch until commit. A transient lock or slow fsync
// must not discard it or allow a later batch to overtake it.
func (c *Collector) persist(ctx context.Context, batch []Event) error {
	if c.async != nil {
		return c.appendBatch(ctx, batch, true)
	}
	pause := 50 * time.Millisecond
	for {
		// Never wait inside a transaction. The exporter needs the same
		// SQLite connection to delete the rows it has delivered.
		select {
		case <-c.spaceChanged:
			c.allowEviction = false
		default:
		}
		err := c.appendBatch(ctx, batch, !c.allowEviction)
		if errors.Is(err, errAwaitExport) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-c.spaceChanged: // Re-check the limit in the next transaction.
			case <-c.draining:
				if c.allowEviction {
					return errAwaitExport
				}
				c.allowEviction = true
			case <-time.After(exportGrace):
				c.allowEviction = true
			}
			continue
		}
		if err == nil {
			c.note(spoolIssue, nil)
			return nil
		}
		c.note(spoolIssue, err)
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(pause):
			c.retries.Add(1)
			pause = min(pause*2, time.Second)
		}
	}
}

func (c *Collector) write(ctx context.Context) {
	defer c.writer.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var journal natJournal
	var sessions sessionLog
	batch := make([]Event, 0, burstBatch)
	for {
		closed := false
		select {
		case e, open := <-c.queue:
			if open {
				if c.nflogConntrack.Load() && sessions.deferClose(e) {
					continue
				}
				sessions.observe(e)
				if journal.current.observe(e) {
					continue
				}
				batch = append(batch, *e)
				if e.Kind != "new" || !e.NAT {
					recycleIngress(e)
				}
				if len(batch) < normalBatch || (len(batch) < burstBatch && len(c.queue) > 0) {
					continue
				}
			} else {
				closed = true
				batch = journal.flush(batch, true)
				batch = sessions.flush(batch, true)
			}
		case <-t.C:
			batch = journal.flush(batch, false)
			batch = sessions.flush(batch, false)
		}
		for rest := batch; len(rest) > 0; {
			n := min(len(rest), burstBatch)
			if err := c.persist(ctx, rest[:n]); err != nil {
				// Only Close cancels this context, after producers and the queue stop.
				c.writerErr = err
				c.lost.Add(uint64(c.buffered.Swap(0)))
				return
			}
			c.buffered.Add(-int64(n))
			rest = rest[n:]
		}
		clear(batch)
		batch = batch[:0]
		if closed {
			return
		}
	}
}

func (c *Collector) appendBatch(ctx context.Context, batch []Event, protect bool) error {
	if c.async != nil && len(batch) != 0 {
		return c.async.enqueue(batch, 0)
	}
	return c.appendWAL(ctx, batch, protect)
}

func (c *Collector) appendWAL(ctx context.Context, batch []Event, protect bool) error {
	if len(batch) == 0 {
		return nil
	}
	// SQLite can reuse pages released by a FIFO trim in the same transaction.
	// Roll back an oversized attempt before retrying with a larger trim.
	trim := 0
	for {
		err := c.tryAppend(ctx, batch, protect, trim)
		if !errors.Is(err, errDiskLimit) {
			return err
		}
		if protect {
			return errAwaitExport
		}
		if trim >= 10000000 {
			return err
		}
		// One batch normally frees enough pages. Allow for a partially
		// filled first page before doubling for larger incoming records.
		switch trim {
		case 0:
			trim = len(batch)
		case len(batch):
			trim += 16
		default:
			trim *= 2
		}
	}
}

var errDiskLimit = errors.New("traffic queue disk limit exceeded")

type walBlock struct {
	worker uint8
	data   []byte
	count  int
	at     int64
}

// Keep at most eight bounded byte buffers per writer. Encoders and segment
// writers own them through the FULL commit or rollback. A concurrent caller
// takes a fresh scratch instead of waiting for a different packet source.
type walScratch [burstBatch / 512][]byte

// Encode protected rows and seal their checksums before acquiring SQLite's
// single writer. Limit each block so readers can ACK a bounded prefix.
func encodeBlocks(batch []Event) []walBlock {
	return encodeLanes(batch, false)
}
func encodeLanes(batch []Event, lanes bool) []walBlock {
	return encodeWAL(batch, lanes, nil)
}

func encodeWAL(batch []Event, lanes bool, scratch [][]byte) []walBlock {
	blocks := make([]walBlock, 0, (len(batch)+511)/512)
	for len(batch) > 0 {
		n := min(len(batch), 512)
		if lanes {
			for i := 1; i < n; i++ {
				if batch[i].worker != batch[0].worker {
					n = i
					break
				}
			}
		}
		var data []byte
		if len(scratch) > 0 {
			data = scratch[0]
		}
		if cap(data) < blockHeader+n*320 {
			data = make([]byte, blockHeader, blockHeader+n*320)
		} else {
			data = data[:blockHeader]
		}
		for i := range n {
			if i == n-1 {
				binary.LittleEndian.PutUint32(data[5:], uint32(len(data)-blockHeader))
			}
			data = appendRow(data, &batch[i])
		}
		sealBlock(data)
		if len(scratch) > 0 {
			if cap(data) <= 256<<10 {
				scratch[0] = data[:0]
			}
			scratch = scratch[1:]
		}
		blocks = append(blocks, walBlock{batch[0].worker, data, n, batch[0].At})
		batch = batch[n:]
	}
	return blocks
}

func (c *Collector) tryAppend(ctx context.Context, batch []Event, protect bool, trim int) (result error) {
	written := len(batch)
	start := time.Now()
	audit := batch[0].Kind == "packet" || batch[0].Kind == "vpp"
	var blocks []walBlock
	if !audit {
		// Serialize NFLOG outside the single writer transaction too. A trim
		// cutting into this batch is rare and must re-encode its suffix.
		blocks = encodeBlocks(batch)
	} else {
		scratch := c.scratch.Swap(nil)
		if scratch == nil {
			scratch = new(walScratch)
		}
		defer c.scratch.CompareAndSwap(nil, scratch)
		if len(batch) >= 2048 && batch[0].Kind == "packet" {
			// Compress the CPU-critical section, not the durability fence.
			// Each encoder owns whole blocks. Publish in serial order.
			var encoded [4][]walBlock
			var wg sync.WaitGroup
			stride := ((len(batch) + 2047) / 2048) * 512
			for i := range encoded {
				lo := i * stride
				if lo >= len(batch) {
					break
				}
				hi := min(lo+stride, len(batch))
				slots := scratch[min(lo/512, len(scratch)):min((hi+511)/512, len(scratch))]
				wg.Go(func() { encoded[i] = encodeWAL(batch[lo:hi], false, slots) })
			}
			wg.Wait()
			for _, part := range encoded {
				blocks = append(blocks, part...)
			}
		} else {
			blocks = encodeWAL(batch, c.workerWAL && batch[0].Kind == "vpp", scratch[:])
		}
	}
	// Leave room for SQLite checkpoints and ACKs when the host disk is
	// almost full. The quota and fallocate checks still guard publication.
	if audit && c.walDir != "" {
		if free, err := diskAvailable(c.walDir); err == nil && !fitsAuditDisk(free, blocks) {
			return errAwaitExport
		}
	}
	var staged stagedWorkers
	if c.workerWAL && batch[0].Kind == "vpp" {
		var err error
		staged, err = c.prepareWorkers(ctx, blocks)
		if err != nil {
			return err
		}
		defer staged.cleanup()
	}
	// A packet segment and the VPP worker files can sync concurrently.
	// Only publication and FIFO cursor allocation need the SQLite writer.
	var prepared string
	if c.workerWAL && batch[0].Kind == "packet" && written >= 512 {
		path, err := c.preparePacket(ctx, blocks)
		if err != nil {
			return err
		}
		prepared = path
		defer os.Remove(path)
	}
	var payloadBytes int64
	c.publish.Lock()
	defer c.publish.Unlock()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	write := walCommit{tx, c.statements}
	// A commit can be reported as failed even if its data is visible. The
	// checkpoint survives ACKs and is atomic with both insertion and eviction.
	if id := batch[len(batch)-1].EventID; id != "" && (!audit || c.async != nil) {
		res, err := tx.ExecContext(ctx, "INSERT INTO writer_checkpoint(id,last_event) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET last_event=excluded.last_event WHERE last_event<>excluded.last_event", id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
	}
	// FIFO ACKs and retention only remove a prefix. Check the sequence
	// span using indexed endpoints, after the checkpoint took the write lock.
	var last int64
	var depth, capacity int
	if err := write.row(ctx, walDepth).Scan(&depth, &capacity, &last); err != nil {
		return err
	}
	// Retain the accompanying decisions too, even if the administrator
	// disables strict mode before the ClickHouse exporter catches up.
	set := c.journalSet()
	if set != nil {
		capacity = set.budget.limit.rows
	}
	durable := audit || c.async != nil || c.AuditReady() || set != nil || c.handoff != nil
	if durable && trim != 0 || (protect || durable) && depth+written > capacity {
		return errAwaitExport
	}

	// An explicit key is the last logical event of a block. AUTOINCREMENT
	// preserves this high-water mark even after the last block is ACKed.
	cut := max(min(trim, depth), depth+written-capacity)
	if cut > 0 {
		// Protect the entire FIFO prefix through the newest unacknowledged
		// packet, even across a restart or a policy change.
		var protected bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM audit_checkpoint WHERE protected_until>?)", last-int64(depth)).Scan(&protected); err != nil {
			return err
		}
		if protected {
			return errAwaitExport
		}
		if _, err = c.trimPrefix(ctx, tx, last-int64(depth)+int64(cut)); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE totals SET evicted=evicted+? WHERE id=1", cut); err != nil {
			return err
		}
		if cut > depth {
			batch = batch[cut-depth:]
			blocks = encodeBlocks(batch)
			last += int64(cut - depth)
		}
	}
	for _, block := range blocks {
		payloadBytes += int64(len(block.data))
	}
	if c.workerWAL && batch[0].Kind == "vpp" {
		// One ring window per worker can be waiting for its durability fence.
		// Persist independently but publish the whole group with one FIFO commit.
		defer func() {
			if result != nil {
				tx.Rollback()
				for _, b := range blocks {
					if len(b.data) == 25 && b.data[0] == 2 {
						c.discardOrphan(int64(binary.LittleEndian.Uint64(b.data[1:])))
					}
				}
			}
		}()
		if err = c.publishWorkers(ctx, tx, blocks, last, staged); err != nil {
			return err
		}
	} else if c.segmented && (audit || durable && c.workerWAL) && written >= 512 && !(c.inlineLane && !c.workerWAL && payloadBytes <= 1<<20) {
		// Small, independently locked lanes can publish both data and cursor
		// in the same FULL SQLite commit. Keep external files for large bursts.
		tail := last + int64(written)
		defer func() {
			if result != nil {
				tx.Rollback()
				c.discardOrphan(tail)
			}
		}()
		if err = c.stageFile(ctx, tx, blocks, tail, prepared); err != nil {
			return err
		}
	}
	for _, block := range blocks {
		last += int64(block.count)
		if _, err = write.exec(ctx, walInsert, last, block.at, block.data, block.count); err != nil {
			return err
		}
	}
	if audit {
		if err = saveRange(ctx, write, c.run, batch); err != nil {
			return err
		}
	}
	if durable {
		if _, err = write.exec(ctx, walFence, last); err != nil {
			return err
		}
	}
	var allocated, diskLimit int64
	if err := write.row(ctx, walAllocation).Scan(&allocated, &diskLimit); err != nil {
		return err
	}
	if set != nil {
		if !set.budget.reserve(c, journalUsage{depth + written, allocated}) {
			return errAwaitExport
		}
	} else if allocated+c.inactiveDisk > diskLimit {
		return errDiskLimit
	}
	beforeSync := time.Now()
	if err = tx.Commit(); err == nil {
		if audit {
			c.times.sync.record(beforeSync, written)
			c.times.append.record(start, written)
		}
		c.recordJournalRate(int64(written), 0, payloadBytes)
		select {
		case c.dataReady <- struct{}{}:
		default:
		}
	} else if set != nil {
		set.budget.recover(c)
	}
	return err
}

// A version byte, CRC and last-row offset protect the fast path without
// having to parse every row on the way from SQLite to ClickHouse.
const blockHeader = 9

func sealBlock(data []byte) {
	data[0] = 1
	binary.LittleEndian.PutUint32(data[1:], crc32.ChecksumIEEE(data[5:]))
}
func unpack(data []byte, n int) ([]byte, int, error) {
	if len(data) > 0 && data[0] != '\x01' && n == 1 {
		// Pending JSON from agents through dev.46.5.
		var e Event
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, 0, err
		}
		return appendRow(nil, &e), 0, nil
	}
	if n < 1 || n > 512 || len(data) <= blockHeader || data[0] != 1 || binary.LittleEndian.Uint32(data[1:]) != crc32.ChecksumIEEE(data[5:]) {
		return nil, 0, errRow
	}
	off := int(binary.LittleEndian.Uint32(data[5:]))
	if off < 0 || off >= len(data)-blockHeader {
		return nil, 0, errRow
	}
	return data[blockHeader:], off, nil
}

// ACK and capacity eviction can end inside a block (legacy 1000-row API).
func (c *Collector) trimPrefix(ctx context.Context, tx *sql.Tx, seq int64) (int64, error) {
	var first, last int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT seq-n FROM spool ORDER BY seq LIMIT 1),0),COALESCE((SELECT max(seq) FROM spool),0)").Scan(&first, &last); err != nil {
		return 0, err
	}
	if seq <= first || last == 0 {
		return 0, nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM spool WHERE seq<=?", seq); err != nil {
		return 0, err
	}
	if seq >= last {
		return last - first, nil
	}
	var end int64
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT seq,n FROM spool ORDER BY seq LIMIT 1").Scan(&end, &n); err != nil {
		return 0, err
	}
	if skip := n - int(end-seq); skip > 0 {
		var data []byte
		if err := tx.QueryRowContext(ctx, "SELECT body FROM spool WHERE seq=?", end).Scan(&data); err != nil {
			return 0, err
		}
		raw, err := c.resolveBlock(data)
		if err != nil {
			return 0, err
		}
		data = raw
		body, off, err := unpack(data, n)
		if err != nil {
			return 0, err
		}
		for range skip {
			_, body, err = readRow(body)
			if err != nil {
				return 0, err
			}
		}
		e, _, err := readRow(body)
		if err != nil {
			return 0, err
		}
		off -= len(data) - blockHeader - len(body)
		data = append(data[:blockHeader], body...)
		binary.LittleEndian.PutUint32(data[5:], uint32(off))
		sealBlock(data)
		if _, err = tx.ExecContext(ctx, "UPDATE spool SET n=?,at=?,body=? WHERE seq=?", n-skip, e.At, data, end); err != nil {
			return 0, err
		}
	}
	return seq - first, nil
}

func (c *Collector) Peek(ctx context.Context) (Batch, error) {
	b, err := c.PeekBulk(ctx, BatchSize)
	if err != nil {
		return Batch{}, err
	}
	events, err := b.Decode()
	return Batch{Cursor: b.Cursor, Events: events}, err
}

func (c *Collector) PeekBulk(ctx context.Context, limit int) (Bulk, error) {
	return c.peekBulk(ctx, limit, 0)
}
func (c *Collector) peekBulk(ctx context.Context, limit int, end int64) (Bulk, error) {
	var b Bulk
	if end == 0 {
		end = 1<<63 - 1
	}
	rows, err := c.reader.QueryContext(ctx, "SELECT seq,n,body,(SELECT max(seq) FROM spool) FROM spool WHERE seq<=? ORDER BY seq LIMIT ?", end, limit)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	var last int
	var reader segmentReader
	defer reader.close()
	for rows.Next() {
		var seq int64
		var n int
		var data sql.RawBytes
		var tailSeq int64
		if err = rows.Scan(&seq, &n, &data, &tailSeq); err != nil {
			return b, err
		}
		raw, err := reader.read(c.walDir, data)
		if err != nil {
			return b, err
		}
		body, off, err := unpack(raw, n)
		if err != nil {
			return b, err
		}
		if len(b.Body)+len(body) > BulkBytes {
			if b.Count == 0 {
				return b, errRow
			}
			break
		}
		if b.Count+n > limit {
			if limit == BulkSize {
				break
			}
			p := body
			for range limit - b.Count {
				off = len(body) - len(p)
				_, p, err = readRow(p)
				if err != nil {
					return b, err
				}
			}
			body = body[:len(body)-len(p)]
			seq -= int64(b.Count + n - limit)
			n = limit - b.Count
		}
		last = len(b.Body) + off
		if b.Count == 0 && n > 0 {
			// The indexed tail comes from this same read snapshot. Estimate from
			// the first complete block and cap speculative allocation at BulkBytes.
			count := min(int64(limit), int64(BulkSize), max(int64(n), min(tailSeq, end)-seq+int64(n)))
			b.Body = make([]byte, 0, min(BulkBytes, int(count)*((len(body)+n-1)/n)))
		}
		b.Body = append(b.Body, body...)
		b.Cursor = seq
		b.Remaining = tailSeq - seq
		b.Count += n
		if b.Count == limit {
			break
		}
	}
	if b.Count > 0 {
		e, tail, err := readRow(b.Body[last:])
		if err != nil || len(tail) != 0 {
			return b, errRow
		}
		b.LastID = e.EventID
	}
	return b, rows.Err()
}

func (c *Collector) Ack(ctx context.Context, seq int64) error {
	return c.ack(ctx, seq, nil)
}

// An IPC ACK must match the immutable part in this WAL, even if another
// worker or a previous collector instance used the same sequence number.
func (c *Collector) AckJournal(ctx context.Context, seq int64, digest []byte) error {
	if !c.inlineLane || len(digest) != 32 || seq < 1 {
		return errors.New("invalid journal acknowledgement")
	}
	return c.ack(ctx, seq, digest)
}

func (c *Collector) JournalRun() string { return c.run }

func (c *Collector) ack(ctx context.Context, seq int64, digest []byte) error {
	c.publish.Lock()
	defer c.publish.Unlock()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var until, protected int64
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT end_seq FROM export_flight),0),COALESCE((SELECT protected_until FROM audit_checkpoint),0)").Scan(&until, &protected); err != nil {
		return err
	}
	if until != 0 && seq != until {
		return errors.New("unexpected protected export ACK")
	}
	if digest != nil {
		var saved []byte
		if until != seq || tx.QueryRowContext(ctx, "SELECT digest FROM export_digest WHERE id=1").Scan(&saved) != nil || !bytes.Equal(saved, digest) {
			return errors.New("journal flight mismatch")
		}
	}
	if protected != 0 && seq > protected {
		var tail int64
		if err = tx.QueryRowContext(ctx, "SELECT COALESCE(max(seq),0) FROM spool").Scan(&tail); err != nil {
			return err
		}
		if seq > tail && tail != 0 {
			return errors.New("ACK beyond traffic queue")
		}
	}
	if until != 0 {
		if _, err = tx.ExecContext(ctx, "DELETE FROM export_flight WHERE id=1"); err != nil {
			return err
		}
	}
	n, err := c.trimPrefix(ctx, tx, seq)
	if err != nil {
		return err
	}
	retired, err := retiredFiles(ctx, tx, seq)
	if err != nil {
		return err
	}
	set := c.journalSet()
	var remaining journalUsage
	if set != nil {
		if err = tx.QueryRowContext(ctx, journalSizeSQL).Scan(&remaining.rows, &remaining.bytes); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		if set != nil {
			set.budget.recover(c)
		}
		return err
	}
	for _, tail := range retired {
		if e := os.Remove(segmentPath(c.walDir, tail)); e != nil && !os.IsNotExist(e) {
			c.AuditError()
		}
	}
	if set != nil {
		set.budget.update(c, remaining)
	}
	if n > 0 {
		c.recordJournalRate(0, n, 0)
		if set != nil {
			set.notifySpace()
		} else {
			c.notifySpace()
		}
	}
	return nil
}

func (c *Collector) notifySpace() {
	select {
	case c.spaceChanged <- struct{}{}:
	default:
	}
}

func (c *Collector) Status(ctx context.Context) (Status, error) {
	c.journals.RLock()
	defer c.journals.RUnlock()
	c.mu.Lock()
	ct, nf, l7 := c.conntrackReceived, c.nflogReceived, c.l7Received
	peak, overflow, buffered := c.peak, c.overflow, c.buffered.Load()
	var active []string
	for _, issue := range c.issues {
		if issue != "" {
			active = append(active, issue)
		}
	}
	message := strings.Join(active, " · ")
	c.mu.Unlock()
	acct, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	s := Status{
		Async:         c.AsyncAuditStats(),
		ConntrackLoss: c.conntrackLoss.Load(), NFLOGLoss: c.nflogLoss.Load(), Audit: c.PacketAuditStats(), AuditWindow: c.audit.ledger.snapshot(),
		Run: c.run, ConntrackReceived: ct, NFLOGReceived: nf, L7Received: l7,
		Buffered: buffered, BufferPeak: peak, BufferOverflow: overflow,
		BufferLimit: cap(c.queue) + burstBatch + 2*natWindowLimit + 2*closeWindowLimit, WriteRetries: c.retries.Load(),
		NFLOGInvalid: c.nflogInvalid.Load(), Conntrack: c.conntrack.Load(), NFLOG: c.nflog.Load(),
		NFLOGConntrack: c.nflogConntrack.Load(), Lost: c.lost.Load(), IncompleteSnapshots: c.incompleteSnapshots.Load(),
		Error: message, Accounting: strings.TrimSpace(string(acct)) == "1",
	}
	if free, err := diskAvailable(c.walDir); err == nil {
		s.DiskFree = &free
	}
	if err := c.journalStatus(ctx, &s); err != nil {
		return s, err
	}
	s.DiskAllocatedBytes += c.inactiveDisk
	s.DiskUsedBytes += c.inactiveDisk
	if set := c.lanes.Load(); set != nil {
		for i, child := range set.Writers() {
			if err := child.addJournalStatus(ctx, &s, i+1); err != nil {
				return s, err
			}
		}
	}
	c.rates.report(time.Now(), &s)
	return s, nil
}

func (c *Collector) journalStatus(ctx context.Context, s *Status) error {
	if c.workerWAL {
		rows, e := c.reader.QueryContext(ctx, "SELECT worker,rows,bytes FROM worker_depth WHERE rows>0")
		if e != nil {
			return e
		}
		s.WorkerQueues = make(map[int]WorkerDepth)
		for rows.Next() {
			var id int
			var d WorkerDepth
			if e = rows.Scan(&id, &d.Rows, &d.Bytes); e != nil {
				rows.Close()
				return e
			}
			s.WorkerQueues[id] = d
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return e
		}
	}
	err := c.reader.QueryRowContext(ctx, "SELECT "+queueSize+`,
 COALESCE((SELECT at FROM spool ORDER BY seq LIMIT 1),0),evicted,capacity,limit_mib,
 (SELECT mode FROM queue_delivery WHERE id=1),COALESCE((SELECT end_seq-begin_seq+1 FROM export_flight WHERE id=1),0),
 (page_count-freelist_count)*page_size+`+fileBytes+`,page_count*page_size+`+fileBytes+`
 FROM totals,queue_config,queue_disk,pragma_page_count,pragma_freelist_count,pragma_page_size`).Scan(&s.Queued, &s.Oldest, &s.Evicted, &s.Capacity, &s.DiskMiB, &s.QueueMode, &s.FlightRows, &s.DiskUsedBytes, &s.DiskAllocatedBytes)
	if err == nil && c.deliverySet != nil {
		s.QueueMode = c.deliverySet.mode.Load().(string)
		limit := c.deliverySet.budget.limits()
		s.Capacity, s.DiskMiB = limit.rows, int(limit.bytes>>20)
	}
	return err
}

// LogApplication uses a tagged flow id so an existing RowBinary v1 collector
// and table can ingest application records without a destructive migration.
func (c *Collector) LogApplication(e Event, master, app, category, group string) {
	e.Kind = "l7"
	e.Direction = "forward"
	e.FlowID += strings.Join([]string{"", master, app, category, group}, "|")
	e.Packets, e.Bytes, e.ReplyPackets, e.ReplyBytes = nil, nil, nil, nil
	if users := c.portal.Load(); users != nil && time.Now().Before(users.until) {
		if u := users.byIP[e.Source]; u != "" {
			e.FlowID += "|" + u
		}
	}
	c.enqueue(e)
}

type portalUsers struct {
	byIP  map[string]string
	until time.Time
}

func (c *Collector) SetPortalUsers(users map[string]string) {
	c.portal.Store(&portalUsers{users, time.Now().Add(45 * time.Second)})
}

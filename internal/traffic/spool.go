package traffic

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// Skip empty fields only in the on-disk JSON. The explicit conversion from
// Event checks field names, types and order at compile time. Old agents can
// read these records on rollback, and ClickHouse still receives every column.
type spoolEvent struct {
	EventID              string  `json:"event_id,omitempty"`
	Device               string  `json:"device,omitempty"`
	Boot                 string  `json:"boot,omitempty"`
	Namespace            string  `json:"namespace,omitempty"`
	At                   int64   `json:"at_ms,omitempty"`
	Kind                 string  `json:"kind,omitempty"`
	FlowID               string  `json:"flow_id,omitempty"`
	Zone                 uint16  `json:"zone,omitempty"`
	SourceCountry        string  `json:"src_country,omitempty"`
	Source               string  `json:"src,omitempty"`
	Destination          string  `json:"dst,omitempty"`
	SourcePort           uint16  `json:"sport,omitempty"`
	DestinationPort      uint16  `json:"dport,omitempty"`
	ReplySource          string  `json:"reply_src,omitempty"`
	ReplyDestination     string  `json:"reply_dst,omitempty"`
	ReplySourcePort      uint16  `json:"reply_sport,omitempty"`
	ReplyDestinationPort uint16  `json:"reply_dport,omitempty"`
	Protocol             uint8   `json:"proto,omitempty"`
	NAT                  bool    `json:"nat,omitempty"`
	Bytes                *uint64 `json:"bytes,omitempty"`
	Packets              *uint64 `json:"packets,omitempty"`
	ReplyBytes           *uint64 `json:"reply_bytes,omitempty"`
	ReplyPackets         *uint64 `json:"reply_packets,omitempty"`
	RuleName             string  `json:"rule_name,omitempty"`
	Rule                 string  `json:"rule,omitempty"`
	Revision             int64   `json:"revision,omitempty"`
	Action               string  `json:"action,omitempty"`
	Direction            string  `json:"direction,omitempty"`
	In                   uint32  `json:"in_ifindex,omitempty"`
	Out                  uint32  `json:"out_ifindex,omitempty"`
}

const spoolSchema = `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=2500;
	PRAGMA journal_size_limit=25165824; PRAGMA wal_autocheckpoint=4096;
	CREATE TABLE IF NOT EXISTS spool(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, body BLOB NOT NULL);
	CREATE TABLE IF NOT EXISTS writer_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), last_event TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS totals(id INTEGER PRIMARY KEY CHECK(id=1), evicted INTEGER NOT NULL);
	INSERT OR IGNORE INTO totals VALUES(1,0);
` + queueSchema

const (
	// Reserve pointers only. Event payloads live until the writer consumes them.
	burstCapacity = 1 << 17
	normalBatch   = 512
	burstBatch    = 4096
	// RunTraffic polls an idle spool every two seconds.
	exportGrace = 5 * time.Second
)

var errAwaitExport = errors.New("waiting for traffic ACK")

type Collector struct {
	rates                            queueRates
	db, reader                       *sql.DB
	cancelWriter                     context.CancelFunc
	spaceChanged, draining           chan struct{}
	allowEviction                    bool   // writer only, after a stalled exporter
	peak, overflow                   uint64 // guarded by mu
	writerErr                        error
	queue                            chan *Event
	stop                             context.CancelFunc
	sources, writer                  sync.WaitGroup
	lost                             atomic.Uint64
	nflogInvalid                     atomic.Uint64
	retries                          atomic.Uint64
	buffered                         atomic.Int64
	incompleteSnapshots              atomic.Uint64
	conntrack                        atomic.Bool
	nflog                            atomic.Bool
	nflogConntrack                   atomic.Bool
	mu                               sync.Mutex
	issues                           [3]string
	conntrackReceived, nflogReceived uint64
	device, boot, namespace, run     string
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

func Open(dir string) (*Collector, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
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
	c.startWriter()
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
	c.draining = make(chan struct{})
	c.rates.started = time.Now()
	c.writer.Add(1)
	go c.write(ctx)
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
	return errors.Join(c.writerErr, c.reader.Close(), c.db.Close())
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

func (c *Collector) enqueue(e Event) {
	e.Device, e.Boot, e.Namespace = c.device, c.boot, c.namespace
	// Snapshot both input counters at the same sequence boundary as the event ID.
	c.mu.Lock()
	if e.Kind == "rule" {
		c.nflogReceived++
	} else {
		c.conntrackReceived++
	}
	e.EventID = c.run + "-" + strconv.FormatUint(c.nflogReceived+c.conntrackReceived, 10)
	pending := c.buffered.Add(1)
	select {
	case c.queue <- &e:
		c.peak = max(c.peak, uint64(pending))
	default:
		c.buffered.Add(-1)
		c.overflow++
		c.lost.Add(1)
	}
	c.mu.Unlock()
}

// The writer owns this batch until commit. A transient lock or slow fsync
// must not discard it or allow a later batch to overtake it.
func (c *Collector) persist(ctx context.Context, batch []Event) error {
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
	batch := make([]Event, 0, burstBatch)
	for {
		closed := false
		select {
		case e, open := <-c.queue:
			if open {
				if journal.current.observe(e) {
					continue
				}
				batch = append(batch, *e)
				if len(batch) < normalBatch || (len(batch) < burstBatch && len(c.queue) > 0) {
					continue
				}
			} else {
				closed = true
				batch = journal.flush(batch, true)
			}
		case <-t.C:
			batch = journal.flush(batch, false)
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

func (c *Collector) tryAppend(ctx context.Context, batch []Event, protect bool, trim int) error {
	written := len(batch)
	var payloadBytes int64
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A commit can be reported as failed even if its data is visible. The
	// checkpoint survives ACKs and is atomic with both insertion and eviction.
	if id := batch[len(batch)-1].EventID; id != "" {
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
	var depth, capacity int
	if err := tx.QueryRowContext(ctx, "SELECT "+queueSize+",capacity FROM queue_config WHERE id=1").Scan(&depth, &capacity); err != nil {
		return err
	}
	if protect && depth+written > capacity {
		return errAwaitExport
	}
	var evicted int64
	if trim > 0 {
		res, err := tx.ExecContext(ctx, "DELETE FROM spool WHERE seq < (SELECT min(seq) FROM spool)+?", trim)
		if err != nil {
			return err
		}
		if evicted, err = res.RowsAffected(); err != nil {
			return err
		}
	}
	// Keep each statement below the legacy SQLite host-parameter limit.
	// Only the last rowid of the transaction is needed for FIFO eviction.
	const rows = 128
	var last int64
	args := make([]any, 0, 2*min(len(batch), rows))
	for len(batch) > 0 {
		n := min(len(batch), rows)
		args = args[:0]
		for _, e := range batch[:n] {
			body, err := json.Marshal(spoolEvent(e))
			if err != nil {
				return err
			}
			payloadBytes += int64(len(body))
			args = append(args, e.At, body)
		}
		query := "INSERT INTO spool(at,body) VALUES(?,?)" + strings.Repeat(",(?,?)", n-1)
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		last, err = result.LastInsertId()
		if err != nil {
			return err
		}
		batch = batch[n:]
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM spool WHERE seq<=?-(SELECT capacity FROM queue_config WHERE id=1)", last)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	n += evicted
	if n > 0 {
		if _, err = tx.ExecContext(ctx, "UPDATE totals SET evicted=evicted+? WHERE id=1", n); err != nil {
			return err
		}
	}
	var over bool
	if err := tx.QueryRowContext(ctx, "SELECT page_count*page_size > limit_mib*1048576 FROM pragma_page_count,pragma_page_size,queue_disk WHERE id=1").Scan(&over); err != nil {
		return err
	}
	if over {
		return errDiskLimit
	}
	if err = tx.Commit(); err == nil {
		c.rates.add(time.Now(), int64(written), 0, payloadBytes)
	}
	return err
}

func (c *Collector) Peek(ctx context.Context) (Batch, error) {
	out := Batch{Events: []Event{}}
	rows, err := c.reader.QueryContext(ctx, "SELECT seq,body FROM spool ORDER BY seq LIMIT ?", BatchSize)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var body []byte
		var e Event
		if err = rows.Scan(&out.Cursor, &body); err != nil {
			return out, err
		}
		if err = json.Unmarshal(body, &e); err != nil {
			return out, err
		}
		out.Events = append(out.Events, e)
	}
	return out, rows.Err()
}

func (c *Collector) Ack(ctx context.Context, seq int64) error {
	result, err := c.db.ExecContext(ctx, "DELETE FROM spool WHERE seq<=?", seq)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if n > 0 {
		c.rates.add(time.Now(), 0, n, 0)
		c.notifySpace()
	}
	return err
}

func (c *Collector) notifySpace() {
	select {
	case c.spaceChanged <- struct{}{}:
	default:
	}
}

func (c *Collector) Status(ctx context.Context) (Status, error) {
	c.mu.Lock()
	ct, nf := c.conntrackReceived, c.nflogReceived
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
		Run: c.run, ConntrackReceived: ct, NFLOGReceived: nf,
		Buffered: buffered, BufferPeak: peak, BufferOverflow: overflow,
		BufferLimit: cap(c.queue) + burstBatch + 2*natWindowLimit, WriteRetries: c.retries.Load(),
		NFLOGInvalid: c.nflogInvalid.Load(), Conntrack: c.conntrack.Load(), NFLOG: c.nflog.Load(),
		NFLOGConntrack: c.nflogConntrack.Load(), Lost: c.lost.Load(), IncompleteSnapshots: c.incompleteSnapshots.Load(),
		Error: message, Accounting: strings.TrimSpace(string(acct)) == "1",
	}
	err := c.reader.QueryRowContext(ctx, "SELECT "+queueSize+`,
 COALESCE((SELECT at FROM spool ORDER BY seq LIMIT 1),0),evicted,capacity,limit_mib,
 (page_count-freelist_count)*page_size,page_count*page_size
 FROM totals,queue_config,queue_disk,pragma_page_count,pragma_freelist_count,pragma_page_size`).Scan(&s.Queued, &s.Oldest, &s.Evicted, &s.Capacity, &s.DiskMiB, &s.DiskUsedBytes, &s.DiskAllocatedBytes)
	if err == nil {
		c.rates.report(time.Now(), &s)
	}
	return s, err
}

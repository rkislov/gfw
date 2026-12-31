package traffic

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sync"
	"time"
)

// Keep the two-column layout for readers from older releases.
const queueSchema = `
 CREATE TABLE IF NOT EXISTS queue_config(id INTEGER PRIMARY KEY CHECK(id=1), capacity INTEGER NOT NULL CHECK(capacity BETWEEN 10000 AND 10000000));
 INSERT OR IGNORE INTO queue_config VALUES(1,2000000);
 CREATE TABLE IF NOT EXISTS queue_disk(id INTEGER PRIMARY KEY CHECK(id=1), limit_mib INTEGER NOT NULL CHECK(limit_mib BETWEEN 64 AND 32768));
 INSERT OR IGNORE INTO queue_disk VALUES(1,2048);`

func migrateQueue(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version == 0 {
		// Replace only the old capacity constraint. Never copy or renumber the FIFO.
		if _, err = tx.Exec(`ALTER TABLE queue_config RENAME TO old_queue_config;` + queueSchema + `
   UPDATE queue_config SET capacity=(SELECT CASE capacity WHEN 50000 THEN 2000000 ELSE capacity END FROM old_queue_config WHERE id=1);
   DROP TABLE old_queue_config;
   PRAGMA user_version=1;`); err != nil {
			return err
		}
	}
	if err = ensureBlockColumn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// A backup can restore queue limits before the upgraded agent first runs.
func ensureBlockColumn(tx *sql.Tx) error {
	var columns int
	if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('spool') WHERE name='n'").Scan(&columns); err != nil {
		return err
	}
	if columns == 0 {
		if _, err := tx.Exec("ALTER TABLE spool ADD COLUMN n INTEGER NOT NULL DEFAULT 1"); err != nil {
			return err
		}
	}
	return nil
}

// Only prefix deletions are allowed. Indexed endpoints avoid scanning up to 10M rows.
const queueSize = "COALESCE((SELECT max(seq) FROM spool)-(SELECT seq-n FROM spool ORDER BY seq LIMIT 1),0)"

type QueueConfig struct {
	Mode    string `json:"queue_mode,omitempty"`
	Limit   int    `json:"limit"`
	DiskMiB int    `json:"disk_mib,omitempty"`
}

var ErrQueueLimit = errors.New("Укажите от 10 000 до 10 000 000 событий и от 64 до 32 768 МиБ. Лимиты должны вмещать текущую очередь и выделенный файл базы")

func StoreQueueConfig(ctx context.Context, db *sql.DB, cfg QueueConfig) error {
	if (cfg.Mode != "" && !ValidQueueMode(cfg.Mode)) || cfg.Limit < 10000 || cfg.Limit > 10000000 || (cfg.DiskMiB != 0 && (cfg.DiskMiB < 64 || cfg.DiskMiB > 32768)) {
		return ErrQueueLimit
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = ensureBlockColumn(tx); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "UPDATE queue_config SET capacity=? WHERE id=1 AND "+queueSize+"<=?", cfg.Limit, cfg.Limit)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrQueueLimit
	}
	// Legacy requests and backups specify only the number of events.
	if cfg.DiskMiB != 0 {
		if _, err = tx.ExecContext(ctx, fileSchema); err != nil {
			return err
		}
		var allocated int64
		if err := tx.QueryRowContext(ctx, "SELECT page_size*page_count+"+fileBytes+" FROM pragma_page_size,pragma_page_count").Scan(&allocated); err != nil {
			return err
		}
		if allocated > int64(cfg.DiskMiB)<<20 {
			return ErrQueueLimit
		}
		if _, err = tx.ExecContext(ctx, "UPDATE queue_disk SET limit_mib=? WHERE id=1", cfg.DiskMiB); err != nil {
			return err
		}
	}
	if cfg.Mode != "" {
		if _, err = tx.ExecContext(ctx, deliverySchema); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE queue_delivery SET mode=? WHERE id=1", cfg.Mode); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (c *Collector) SetQueueConfig(ctx context.Context, cfg QueueConfig) error {
	if c.deliverySet != nil {
		return c.deliverySet.parent.SetQueueConfig(ctx, cfg)
	}
	c.journals.Lock()
	defer c.journals.Unlock()
	// No in-flight publication may straddle a limit change. All normal
	// transactions take just their own writer lock.
	for _, w := range c.JournalWriters() {
		w.publish.Lock()
		defer w.publish.Unlock()
	}
	set := c.lanes.Load()
	if set != nil {
		used := set.budget.used
		if used.rows > cfg.Limit || cfg.DiskMiB != 0 && used.bytes > int64(cfg.DiskMiB)<<20 {
			return ErrQueueLimit
		}
	} else if c.inactiveDisk != 0 && cfg.DiskMiB != 0 {
		var usage journalUsage
		if err := c.reader.QueryRowContext(ctx, journalSizeSQL).Scan(&usage.rows, &usage.bytes); err != nil {
			return err
		}
		if usage.bytes+c.inactiveDisk > int64(cfg.DiskMiB)<<20 {
			return ErrQueueLimit
		}
	}
	if err := StoreQueueConfig(ctx, c.db, cfg); err != nil {
		return err
	}
	if set != nil {
		set.budget.mu.Lock()
		set.budget.limit.rows = cfg.Limit
		if cfg.DiskMiB != 0 {
			set.budget.limit.bytes = int64(cfg.DiskMiB) << 20
		}
		set.budget.mu.Unlock()
		if cfg.Mode != "" {
			set.mode.Store(cfg.Mode)
		}
		set.notifySpace()
	} else {
		c.notifySpace()
	}
	return nil
}

func (c *Collector) SetQueueLimit(ctx context.Context, limit int) error {
	return c.SetQueueConfig(ctx, QueueConfig{Limit: limit})
}

// Aggregate successful commits, independent of dashboard polling.
type rateBucket struct{ second, writes, acks, payload int64 }
type queueRates struct {
	mu      sync.Mutex
	started time.Time
	buckets [30]rateBucket
}

func (r *queueRates) add(now time.Time, writes, acks, payload int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started.IsZero() {
		r.started = now
	}
	second := int64(now.Sub(r.started) / time.Second)
	b := &r.buckets[second%int64(len(r.buckets))]
	if b.second != second {
		*b = rateBucket{second: second}
	}
	b.writes += writes
	b.acks += acks
	b.payload += payload
}

func (r *queueRates) report(now time.Time, s *Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started.IsZero() {
		return
	}
	elapsed := now.Sub(r.started).Seconds()
	first := max(0, int64(elapsed)-int64(len(r.buckets))+1)
	span := max(1, elapsed-float64(first))
	var writes, acks, payload int64
	for _, b := range r.buckets {
		if b.second >= first {
			writes += b.writes
			acks += b.acks
			payload += b.payload
		}
	}
	s.DrainSeconds = nil
	if acks > writes && s.Queued > 0 {
		seconds := int64(math.Ceil(float64(s.Queued) * span / float64(acks-writes)))
		s.DrainSeconds = &seconds
	}
	s.FillSeconds = nil
	s.WriteRate = float64(writes) / span
	s.AckRate = float64(acks) / span
	// Additional payload for a five-minute ClickHouse outage. Estimate
	// from incoming data, never from net growth while export is healthy.
	s.OutageRows = int64(math.Ceil(s.WriteRate * 300))
	s.OutageBytes = int64(math.Ceil(float64(payload) * 300 / span))
	remaining := float64(s.Capacity - s.Queued)
	s.FillLimit = "events"
	if s.Queued > 0 && s.DiskUsedBytes > 0 {
		free := (int64(s.DiskMiB) << 20) - s.DiskUsedBytes
		bytesPerRow := float64(s.DiskUsedBytes) / float64(s.Queued)
		// At low depths the SQLite schema dominates page usage. Estimate
		// from recent payloads until the FIFO spans enough pages.
		if s.Queued < 128 && writes > 0 && payload > 0 {
			bytesPerRow = float64(payload) / float64(writes)
		}
		diskRows := float64(free) / bytesPerRow
		if diskRows < remaining {
			remaining = diskRows
			s.FillLimit = "disk"
		}
	}
	if remaining <= 0 {
		s.FillSeconds = new(int64)
	} else if writes > acks && s.Queued > 0 {
		seconds := int64(math.Ceil(remaining * span / float64(writes-acks)))
		s.FillSeconds = &seconds
	} else {
		s.FillLimit = ""
	}
}

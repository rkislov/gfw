package traffic

import (
	"context"
	"database/sql"
	"time"
)

// Profiles affect scheduling only. Flight boundaries, data, durability and
// the receipt required to retire the FIFO are independent of this setting.
const (
	Balanced       = "balanced"
	Economy        = "economy"
	Latency        = "latency"
	deliverySchema = `CREATE TABLE IF NOT EXISTS queue_delivery(
 id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL CHECK(mode IN ('balanced','economy','latency')));
 INSERT OR IGNORE INTO queue_delivery VALUES(1,'balanced');`
)

func ValidQueueMode(mode string) bool {
	return mode == Balanced || mode == Economy || mode == Latency
}

// Limit the server-side cost of both ordinary receipts and recovery reads.
func receiptThreads(economy bool) string {
	if economy {
		return "1"
	}
	return "2"
}

// Older backups and spools can lack the mode. Do not mask other SQL errors.
func ReadQueueMode(ctx context.Context, db *sql.DB) (string, error) {
	var exists int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='queue_delivery'").Scan(&exists); err != nil || exists == 0 {
		return Balanced, err
	}
	var mode string
	err := db.QueryRowContext(ctx, "SELECT mode FROM queue_delivery WHERE id=1").Scan(&mode)
	return mode, err
}

func (b Bulk) DeliveryDelay() time.Duration {
	if b.Remaining > 0 || b.Count >= 8192 {
		return 0
	}
	lo, hi, target := 10, 150, 4096
	switch b.Mode {
	case Economy:
		lo, hi, target = 50, 400, 8192
	case Latency:
		hi, target = 40, 1024
	}
	return time.Duration(max(lo, min(hi, target*lo/max(1, b.Count)))) * time.Millisecond
}

// Wait only when the reader has already observed an empty queue. Buffered
// notifications cover commits between the SELECT and the wait. A timeout
// also covers a concurrent reader that consumed a notification.
func (c *Collector) WaitForWrite(ctx context.Context, timeout time.Duration) bool {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return false
	case <-c.dataReady:
		return true
	}
}

package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
)

// Segment metadata and protected RowBinary blocks share the same FULL WAL
// transaction. ACKs release payloads, never the recent reconciliation index.
const segmentSchema = `
CREATE TABLE IF NOT EXISTS packet_ranges (
 id INTEGER PRIMARY KEY AUTOINCREMENT, run TEXT NOT NULL, lo INTEGER NOT NULL, hi INTEGER NOT NULL,
 orig INTEGER NOT NULL, reply INTEGER NOT NULL, earliest INTEGER NOT NULL, latest INTEGER NOT NULL, reply_sum INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS packet_directions (id INTEGER PRIMARY KEY, bits BLOB NOT NULL);
CREATE TRIGGER IF NOT EXISTS expire_directions AFTER DELETE ON packet_ranges BEGIN DELETE FROM packet_directions WHERE id=old.id; END;
CREATE TABLE IF NOT EXISTS export_digest(id INTEGER PRIMARY KEY CHECK(id=1), digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS export_flight (id INTEGER PRIMARY KEY CHECK(id=1),begin_seq INTEGER NOT NULL,end_seq INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS clear_digest AFTER DELETE ON export_flight BEGIN DELETE FROM export_digest WHERE id=old.id; END;
`

type AuditSegment struct {
	ID     int64       `json:"id"`
	Run    string      `json:"run"`
	Window AuditWindow `json:"window"`
}

// Only extend a continuous range. In particular a failed durable write
// leaves its serial unclaimed, even if the next batch succeeds.
func saveRange(ctx context.Context, tx walCommit, run string, events []Event) error {
	if len(events) == 0 || events[0].Kind != "packet" || !runPattern.MatchString(run) {
		return nil
	}
	first, err := strconv.ParseUint(strings.TrimPrefix(events[0].EventID, run+"-p-"), 10, 63)
	if err != nil || first == 0 {
		return errRow
	}
	for len(events) > 0 {
		n := min(len(events), auditSpan)
		w := AuditWindow{First: first, Last: first + uint64(n) - 1, MinMS: events[0].At}
		for i := range n {
			e := &events[i]
			w.MinMS = min(w.MinMS, e.At)
			w.MaxMS = max(w.MaxMS, e.At)
			switch e.Direction {
			case "original":
				w.Original++
			case "reply":
				w.Reply++
				w.ReplySum += (first + uint64(i)) & 0xffffffff
			default:
				return errRow
			}
		}
		res, err := tx.exec(ctx, walExtend, w.Last, w.Original, w.Reply, w.MinMS, w.MaxMS, w.ReplySum, run, first-1, int64(w.Last)-auditSpan)
		if err != nil {
			return err
		}
		changed, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			if _, err = tx.ExecContext(ctx, "INSERT INTO packet_ranges(run,lo,hi,orig,reply,earliest,latest,reply_sum) VALUES(?,?,?,?,?,?,?,?)", run, w.First, w.Last, w.Original, w.Reply, w.MinMS, w.MaxMS, w.ReplySum); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM packet_ranges WHERE id <= (SELECT max(id)-8192 FROM packet_ranges)"); err != nil {
				return err
			}
		}
		var id, lo uint64
		var bits []byte
		if err = tx.row(ctx, walReadBits).Scan(&id, &lo, &bits); err != nil {
			return err
		}
		if lo > first || first-lo > auditSpan || uint64(len(bits)) != (first-lo+7)/8 {
			return errRow
		}
		for i, e := range events[:n] {
			bits = markDirection(bits, first-lo+uint64(i), e.Direction == "reply")
		}
		if _, err = tx.exec(ctx, walWriteBits, id, bits); err != nil {
			return err
		}
		events = events[n:]
		first = w.Last + 1
	}
	return nil
}

func (c *Collector) AuditSegments(ctx context.Context, before int64) ([]AuditSegment, error) {
	rows, err := c.reader.QueryContext(ctx, `SELECT id,run,lo,hi,orig,reply,earliest,latest,reply_sum,bits FROM packet_ranges LEFT JOIN packet_directions USING(id) WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT 32`, before, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []AuditSegment{}
	for rows.Next() {
		var s AuditSegment
		w := &s.Window
		var bits []byte
		if err := rows.Scan(&s.ID, &s.Run, &w.First, &w.Last, &w.Original, &w.Reply, &w.MinMS, &w.MaxMS, &w.ReplySum, &bits); err != nil {
			return nil, err
		}
		if len(bits) > 0 {
			w.Directions = directionHash(bits)
		}
		list = append(list, s)
	}
	return list, rows.Err()
}

// Pin the exact protected export boundary before the first network write.
// Even after a restart or concurrent append, a retry submits the same bytes
// and the same ClickHouse deduplication tokens, including the final part.
func (c *Collector) ExportBulk(ctx context.Context) (Bulk, error) {
	c.exportMu.Lock()
	defer c.exportMu.Unlock()
	var begin, end int64
	var digest []byte
	var mode string
	// A buffered signal can be stale. Consume it before the snapshot, never
	// after it, so that a concurrent commit can always wake the next wait.
	select {
	case <-c.dataReady:
	default:
	}
	var pending bool
	err := c.reader.QueryRowContext(ctx, `SELECT mode,COALESCE(begin_seq,0),COALESCE(end_seq,0),digest,EXISTS(SELECT 1 FROM spool)
 FROM queue_delivery LEFT JOIN export_flight USING(id) LEFT JOIN export_digest USING(id) WHERE queue_delivery.id=1`).Scan(&mode, &begin, &end, &digest, &pending)
	if err != nil {
		return Bulk{}, err
	}
	if c.deliverySet != nil {
		mode = c.deliverySet.mode.Load().(string)
	}
	if !pending && end == 0 {
		return Bulk{Mode: mode}, nil
	}
	b, err := c.peekBulk(ctx, BulkSize, end)
	if err != nil {
		return Bulk{}, err
	}
	b.Mode = mode
	start := b.Cursor - int64(b.Count) + 1
	if end != 0 {
		b.Protected = true
		b.Replay = true
		sum := sha256.Sum256(b.Body)
		// Older exports have no digest. Preserve their existing replay protocol.
		if b.Cursor != end || start != begin || digest != nil && !bytes.Equal(sum[:], digest) {
			return Bulk{}, errors.New("changed traffic export segment")
		}
		return b, nil
	}
	if b.Count == 0 {
		return b, nil
	}
	var high int64
	if err = c.reader.QueryRowContext(ctx, "SELECT COALESCE((SELECT protected_until FROM audit_checkpoint),0)").Scan(&high); err != nil {
		return Bulk{}, err
	}
	if high < start {
		return b, nil
	}
	b.Protected = true
	// Reject stale read snapshots if a trim raced with the initial selection.
	sum := sha256.Sum256(b.Body)
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return Bulk{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO export_flight SELECT 1,?,? WHERE (SELECT seq-n+1 FROM spool ORDER BY seq LIMIT 1)=?`, start, b.Cursor, start)
	if err != nil {
		return Bulk{}, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return Bulk{}, errors.New("traffic queue changed before export")
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO export_digest VALUES(1,?)", sum[:]); err != nil {
		return Bulk{}, err
	}
	if err = tx.Commit(); err != nil {
		return Bulk{}, err
	}
	return b, nil
}

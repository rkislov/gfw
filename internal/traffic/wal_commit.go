package traffic

import (
	"context"
	"database/sql"
)

// Each packet lane has a single SQLite writer. Prepare its fixed statements
// once, then bind them to each transaction. The payload, range, capacity and
// checkpoint still share one synchronous FULL commit. Never cache row counts
// or cursors across transactions or share statements between databases.
const (
	walDepth      = "SELECT " + queueSize + ",capacity,COALESCE((SELECT seq FROM sqlite_sequence WHERE name='spool'),0) FROM queue_config WHERE id=1"
	walInsert     = "INSERT INTO spool(seq,at,body,n) VALUES(?,?,?,?)"
	walFence      = "INSERT OR REPLACE INTO audit_checkpoint VALUES(1,?)"
	walAllocation = "SELECT page_count*page_size+" + fileBytes + ",limit_mib*1048576 FROM pragma_page_count,pragma_page_size,queue_disk WHERE id=1"
	walExtend     = `UPDATE packet_ranges SET hi=?,orig=orig+?,reply=reply+?,earliest=min(earliest,?),latest=max(latest,?),reply_sum=reply_sum+?
 WHERE id=(SELECT max(id) FROM packet_ranges) AND id IN (SELECT id FROM packet_directions WHERE id=packet_ranges.id) AND run=? AND hi=? AND lo>?`
	walReadBits  = "SELECT r.id,r.lo,d.bits FROM packet_ranges r LEFT JOIN packet_directions d USING(id) ORDER BY r.id DESC LIMIT 1"
	walWriteBits = "INSERT OR REPLACE INTO packet_directions VALUES(?,?)"
)

type walStatements map[string]*sql.Stmt

func (c *Collector) prepareWAL(packets bool) error {
	queries := []string{walDepth, walInsert, walFence, walAllocation}
	if packets {
		queries = append(queries, walExtend, walReadBits, walWriteBits)
	}
	c.statements = make(walStatements, len(queries))
	for _, query := range queries {
		stmt, err := c.db.Prepare(query)
		if err != nil {
			return err
		}
		c.statements[query] = stmt
	}
	return nil
}

type walCommit struct {
	*sql.Tx
	statements walStatements
}

func (w walCommit) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if stmt := w.statements[query]; stmt != nil {
		return w.StmtContext(ctx, stmt).ExecContext(ctx, args...)
	}
	return w.ExecContext(ctx, query, args...)
}

func (w walCommit) row(ctx context.Context, query string, args ...any) *sql.Row {
	if stmt := w.statements[query]; stmt != nil {
		return w.StmtContext(ctx, stmt).QueryRowContext(ctx, args...)
	}
	return w.QueryRowContext(ctx, query, args...)
}

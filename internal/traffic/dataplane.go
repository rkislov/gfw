package traffic

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/rkislov/gfw/internal/metrics"
)

// Cumulative samples are intentionally separate from connection events:
// telemetry must neither duplicate billed traffic nor block the NFLOG FIFO.
func (c *ClickHouse) Transit(ctx context.Context, s metrics.Transit) error {
	if err := c.execute(ctx, `CREATE TABLE IF NOT EXISTS gfw_dataplane_v1 (
 at_ms Int64, started_ms Int64, engine LowCardinality(String), port LowCardinality(String),
 rx UInt64, tx UInt64, rx_bytes UInt64, tx_bytes UInt64, drops UInt64
 ) ENGINE=ReplacingMergeTree PARTITION BY toYYYYMM(toDateTime(intDiv(at_ms,1000)))
 ORDER BY (engine, started_ms, port, at_ms)
 TTL toDateTime(intDiv(at_ms,1000)) + INTERVAL 30 DAY`, nil); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, p := range s.Ports {
		if err := enc.Encode([]any{s.At, s.Started, s.Engine, p.Name, p.RX, p.TX, p.RXBytes, p.TXBytes, p.Drops}); err != nil {
			return err
		}
	}
	return c.execute(ctx, "INSERT INTO gfw_dataplane_v1 FORMAT JSONCompactEachRow", &buf)
}

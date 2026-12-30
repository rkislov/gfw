package traffic

import (
	"bytes"
	"context"
	"net/url"
	"strconv"
)

// For a contiguous run of protected packets on a local Native installation,
// read the exact rows once in serial order. This avoids uploading the entire
// WAL again as an external table and building multiple full-width hash sets.
// No FINAL or DISTINCT: an extra copy must invalidate the byte comparison.
// A mismatch falls back to the full diagnostic receipt, never to a blind ACK.
func (c *ClickHouse) rangeReceipt(ctx context.Context, s span, b Bulk) (bool, error) {
	p := url.Values{
		"param_start": {strconv.FormatInt(s.MinMS, 10)}, "param_end": {strconv.FormatInt(s.MaxMS, 10)},
		"param_prefix": {s.run + "-p-"}, "param_low": {strconv.FormatUint(s.First, 10)}, "param_high": {strconv.FormatUint(s.Last, 10)},
		"max_threads": {"2"}, "max_execution_time": {"6"}, "max_memory_usage": {"268435456"},
	}
	raw, err := c.postSized(ctx, `SELECT event_id,device,boot,namespace,at_ms,toString(kind),flow_id,zone,src,dst,sport,dport,
 reply_src,reply_dst,reply_sport,reply_dport,proto,toUInt8(nat),bytes,packets,reply_bytes,reply_packets,
 rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex
 FROM gfw_traffic_v1 PREWHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND startsWith(event_id,{prefix:String})
 AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}
 ORDER BY toUInt64OrZero(substring(event_id,36)) FORMAT RowBinary`, nil, p, BulkBytes, "application/octet-stream", len(b.Body))
	return err == nil && bytes.Equal(raw, b.Body), err
}

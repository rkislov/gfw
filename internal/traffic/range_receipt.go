package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/url"
	"strconv"
)

// For a contiguous run of protected packets on a local Native installation,
// read the exact rows once in storage order. This avoids uploading the entire
// WAL again as an external table and building multiple full-width hash sets.
// No FINAL or DISTINCT: an extra copy must invalidate the byte comparison.
// A mismatch falls back to the full diagnostic receipt, never to a blind ACK.
func (c *ClickHouse) rangeReceipt(ctx context.Context, s span, b Bulk, offsets []int) (bool, error) {
	p := url.Values{
		"param_start": {strconv.FormatInt(s.MinMS, 10)}, "param_end": {strconv.FormatInt(s.MaxMS, 10)},
		"param_prefix": {s.run + "-p-"}, "param_low": {strconv.FormatUint(s.First, 10)}, "param_high": {strconv.FormatUint(s.Last, 10)},
		"max_threads": {receiptThreads(b.Mode == Economy)}, "max_execution_time": {"6"}, "max_memory_usage": {"268435456"},
	}
	raw, err := c.postSized(ctx, `SELECT event_id,device,boot,namespace,at_ms,toString(kind),flow_id,zone,src,dst,sport,dport,
 reply_src,reply_dst,reply_sport,reply_dport,proto,toUInt8(nat),bytes,packets,reply_bytes,reply_packets,
 rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex
 FROM gfw_traffic_v1 PREWHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND startsWith(event_id,{prefix:String})
 AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}
 FORMAT RowBinary`, nil, p, BulkBytes, "application/octet-stream", len(b.Body))
	if err != nil || len(raw) != len(b.Body) {
		return false, err
	}
	if bytes.Equal(raw, b.Body) {
		return true, nil
	}
	return matchPacketRows(raw, b, s, offsets), nil
}

// Use the already validated row boundaries from collectSpans. Checking the
// complete bytes for every unique serial proves multiplicity as well as
// content, without sorting in ClickHouse or decoding nullable columns again.
func matchPacketRows(raw []byte, b Bulk, s span, offsets []int) bool {
	if b.Count <= 0 || b.Count > BulkSize || len(raw) != len(b.Body) || len(offsets) != b.Count+1 || offsets[0] != 0 || offsets[b.Count] != len(raw) || s.Last-s.First+1 != uint64(b.Count) {
		return false
	}
	seen := make([]uint64, (b.Count+63)/64)
	for range b.Count {
		size, k := binary.Uvarint(raw)
		if k <= 0 || size < 36 || size > 55 || size > uint64(len(raw)-k) {
			return false
		}
		var serial uint64
		for _, v := range raw[k+35 : k+int(size)] {
			if v < '0' || v > '9' {
				return false
			}
			serial = serial*10 + uint64(v-'0')
		}
		if serial < s.First || serial > s.Last {
			return false
		}
		i := int(serial - s.First)
		mask := uint64(1) << (i % 64)
		if seen[i/64]&mask != 0 {
			return false
		}
		seen[i/64] |= mask
		start, end := offsets[i], offsets[i+1]
		if start < 0 || end <= start || end > len(b.Body) || end-start > len(raw) || !bytes.Equal(b.Body[start:end], raw[:end-start]) {
			return false
		}
		raw = raw[end-start:]
	}
	return len(raw) == 0
}

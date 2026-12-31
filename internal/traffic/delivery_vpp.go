package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"mime/multipart"
	"net/url"
	"strconv"
)

// A writer sees only some VPP serials, possibly across boots. Send the exact
// ID set, not a min/max range. Return all fields, including null flags and
// the original flow_id. One count outside the bounded tuple array also
// detects a duplicate hidden beyond its cap. No FINAL or DISTINCT.
func (c *ClickHouse) vppReceipt(ctx context.Context, d *decisionSet) (bool, error) {
	if d.count <= 0 || d.count > BulkSize || len(d.vppRows) != d.count || len(d.offsets) != d.count+1 {
		return false, errRow
	}
	var body bytes.Buffer
	body.Grow(48*d.count + 256)
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("vpp_ids", "ids.bin")
	if err != nil {
		return false, err
	}
	for i, start := range d.offsets[:d.count] {
		end := d.offsets[i+1]
		if start < 0 || end <= start || end > len(d.data) {
			return false, errRow
		}
		n, k := binary.Uvarint(d.data[start:end])
		if k <= 0 || n == 0 || n > uint64(end-start-k) {
			return false, errRow
		}
		if _, err := part.Write(d.data[start : start+k+int(n)]); err != nil {
			return false, err
		}
	}
	if err := writer.Close(); err != nil {
		return false, err
	}
	params := url.Values{
		"vpp_ids_format": {"RowBinary"}, "vpp_ids_structure": {"id String"},
		"param_start": {strconv.FormatInt(d.first, 10)}, "param_end": {strconv.FormatInt(d.last, 10)},
		"max_threads": {receiptThreads(d.economy)}, "max_execution_time": {"6"}, "max_memory_usage": {"268435456"},
	}
	raw, err := c.postSized(ctx, `SELECT count(),groupArray(32768)(tuple(event_id,device,boot,namespace,at_ms,
 toString(kind),flow_id,zone,src,dst,sport,dport,reply_src,reply_dst,reply_sport,reply_dport,
 proto,toUInt8(nat),bytes,packets,reply_bytes,reply_packets,rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex))
 FROM gfw_traffic_v1 PREWHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND event_id IN (SELECT id FROM vpp_ids) FORMAT RowBinary`, &body, params, BulkBytes+32, writer.FormDataContentType(), len(d.data)+32)
	if err != nil {
		return false, err
	}
	// A mismatch falls through to the existing full diagnostic receipt.
	// Only that query can identify confirmed missing rows for recovery.
	return matchVPPRows(raw, d), nil
}

func matchVPPRows(raw []byte, d *decisionSet) bool {
	if len(raw) < 9 || d.count <= 0 || d.count > BulkSize || len(d.vppRows) != d.count ||
		len(d.offsets) != d.count+1 || binary.LittleEndian.Uint64(raw) != uint64(d.count) {
		return false
	}
	n, k := binary.Uvarint(raw[8:])
	if k <= 0 || n != uint64(d.count) || len(raw)-8-k != len(d.data) {
		return false
	}
	raw = raw[8+k:]
	if bytes.Equal(raw, d.data) {
		return true
	}

	// ClickHouse may reorder whole rows. Locate each by its unique ID,
	// then check all bytes against the already validated frozen WAL row.
	seen := make([]uint64, (d.count+63)/64)
	for range d.count {
		n, k := binary.Uvarint(raw)
		if k <= 0 || n == 0 || n > uint64(len(raw)-k) {
			return false
		}
		i, ok := d.vppRows[string(raw[k:k+int(n)])]
		if !ok || i < 0 || i >= d.count {
			return false
		}
		mask := uint64(1) << (i % 64)
		if seen[i/64]&mask != 0 {
			return false
		}
		seen[i/64] |= mask
		start, end := d.offsets[i], d.offsets[i+1]
		if start < 0 || end <= start || end > len(d.data) || end-start > len(raw) || !bytes.Equal(raw[:end-start], d.data[start:end]) {
			return false
		}
		raw = raw[end-start:]
	}
	return len(raw) == 0
}

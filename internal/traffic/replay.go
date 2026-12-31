package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"mime/multipart"
	"net/url"
	"strconv"
)

// A frozen flight may have been committed by ClickHouse before the exporter
// crashed. Inspect it even after the deduplication window has expired. Use a
// single bounded aggregate so a truncated HTTP response cannot look like an
// empty or partially missing flight. Never use FINAL to hide duplicates.
func (c *ClickHouse) missingRows(ctx context.Context, b Bulk) (Bulk, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("wanted", "ids.bin")
	if err != nil {
		return Bulk{}, err
	}
	var lo, hi int64
	p := b.Body
	for i := 0; i < b.Count; i++ {
		e, next, err := scanRow(p, false, true)
		if err != nil || e.At <= 0 || e.EventID == "" {
			return Bulk{}, errRow
		}
		if i == 0 || e.At < lo {
			lo = e.At
		}
		hi = max(hi, e.At)
		_, n := binary.Uvarint(p)
		if _, err = part.Write(p[:n+len(e.EventID)]); err != nil {
			return Bulk{}, err
		}
		p = next
	}
	if len(p) != 0 {
		return Bulk{}, errRow
	}
	if err = writer.Close(); err != nil {
		return Bulk{}, err
	}
	params := url.Values{"wanted_format": {"RowBinary"}, "wanted_structure": {"id String"},
		"param_lo": {strconv.FormatInt(lo, 10)}, "param_hi": {strconv.FormatInt(hi, 10)}, "max_threads": {receiptThreads(b.Mode == Economy)}, "max_execution_time": {"7"}}
	data, err := c.post(ctx, `SELECT count(),groupArray(32768)(tuple(event_id,device,boot,namespace,at_ms,
 toString(kind),flow_id,zone,src,dst,sport,dport,reply_src,reply_dst,reply_sport,reply_dport,
 proto,nat,bytes,packets,reply_bytes,reply_packets,rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex))
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {lo:Int64} AND {hi:Int64} AND event_id IN (SELECT id FROM wanted)
 FORMAT RowBinary`, &body, params, BulkBytes+32, writer.FormDataContentType())
	if err != nil {
		return Bulk{}, fmt.Errorf("проверка повторной доставки: %w", err)
	}
	return diffRows(b, data)
}

func diffRows(b Bulk, data []byte) (Bulk, error) {
	if len(data) < 9 {
		return Bulk{}, errRow
	}
	count := binary.LittleEndian.Uint64(data)
	n, k := binary.Uvarint(data[8:])
	if k <= 0 || n != count || n > uint64(b.Count) {
		return Bulk{}, errRow
	}
	data = data[8+k:]
	have := make(map[string][]byte, n)
	for range n {
		e, next, err := scanRow(data, false, true)
		if err != nil || e.EventID == "" || have[e.EventID] != nil {
			return Bulk{}, errRow
		}
		have[e.EventID] = data[:len(data)-len(next)]
		data = next
	}
	if len(data) != 0 {
		return Bulk{}, errRow
	}
	out := Bulk{Protected: true}
	seen := make(map[string]bool, b.Count)
	for range b.Count {
		e, next, err := scanRow(b.Body, false, true)
		if err != nil || e.EventID == "" || seen[e.EventID] {
			return Bulk{}, errRow
		}
		seen[e.EventID] = true
		row := b.Body[:len(b.Body)-len(next)]
		if prev, exists := have[e.EventID]; exists {
			if !bytes.Equal(prev, row) {
				return Bulk{}, fmt.Errorf("ClickHouse: содержимое события %s изменено", e.EventID)
			}
			delete(have, e.EventID)
		} else {
			out.Body = append(out.Body, row...)
			out.Count++
		}
		b.Body = next
	}
	if len(have) != 0 || len(b.Body) != 0 {
		return Bulk{}, errRow
	}
	return out, nil
}

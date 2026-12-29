package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/url"
	"strconv"
)

// VPP workers can publish out of order. Rule and L7 events also share
// their sequence with conntrack. Never infer one decision from a range.
type decisionSet struct {
	data        []byte
	count       int
	first, last int64
}

func (d *decisionSet) add(e *Event) {
	if d.count == 0 || e.At < d.first {
		d.first = e.At
	}
	d.last = max(d.last, e.At)
	d.count++
	for _, s := range []string{e.EventID, e.Kind, e.Rule, e.Action, e.Direction, e.FlowID, e.Source, e.Destination, e.ReplySource, e.ReplyDestination} {
		d.data = binary.AppendUvarint(d.data, uint64(len(s)))
		d.data = append(d.data, s...)
	}
	for _, v := range []uint16{e.SourcePort, e.DestinationPort, e.ReplySourcePort, e.ReplyDestinationPort, e.Zone} {
		d.data = binary.LittleEndian.AppendUint16(d.data, v)
	}
	d.data = append(d.data, e.Protocol)
	if e.NAT {
		d.data = append(d.data, 1)
	} else {
		d.data = append(d.data, 0)
	}
	d.data = binary.LittleEndian.AppendUint32(d.data, e.In)
	d.data = binary.LittleEndian.AppendUint32(d.data, e.Out)
	d.data = binary.LittleEndian.AppendUint64(d.data, uint64(e.Revision))
	d.data = binary.LittleEndian.AppendUint64(d.data, uint64(e.At))
}

// Send the expected keys as a request-scoped binary table, never as SQL
// literals. Count rows outside the tuple comparison to catch a duplicate
// with an incorrect verdict, even if a correct copy also exists.
func (c *ClickHouse) verifyDecisions(ctx context.Context, d *decisionSet) error {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("expected", "expected.bin")
	if err != nil {
		return err
	}
	if _, err = part.Write(d.data); err != nil {
		return err
	}
	if err = writer.Close(); err != nil {
		return err
	}
	params := url.Values{"expected_format": {"RowBinary"}, "expected_structure": {"id String, k String, r String, a String, dir String, flow String, s String, d String, rs String, rd String, sp UInt16, dp UInt16, rsp UInt16, rdp UInt16, z UInt16, p UInt8, translated UInt8, input UInt32, output UInt32, rev Int64, ts Int64"},
		"param_start": {strconv.FormatInt(d.first, 10)}, "param_end": {strconv.FormatInt(d.last, 10)}, "max_threads": {"2"}, "max_execution_time": {"6"}}
	raw, err := c.post(ctx, `SELECT count() AS rows, uniqExact(event_id) AS ids,
 countIf((event_id,kind,rule,action,direction,flow_id,src,dst,reply_src,reply_dst,sport,dport,reply_sport,reply_dport,zone,proto,toUInt8(nat),in_ifindex,out_ifindex,revision,at_ms) IN (SELECT * FROM expected)) AS verified
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND event_id IN (SELECT id FROM expected) FORMAT JSONEachRow`, &body, params, 4096, writer.FormDataContentType())
	if err != nil {
		return fmt.Errorf("сверка решений ClickHouse: %w", err)
	}
	var v struct{ Rows, IDs, Verified int }
	if err = json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if v.Rows != d.count || v.IDs != d.count || v.Verified != d.count {
		return fmt.Errorf("решения ClickHouse: ожидается %d, строк %d, уникальных %d, совпало %d", d.count, v.Rows, v.IDs, v.Verified)
	}
	return nil
}

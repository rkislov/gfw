package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/url"
	"strconv"
	"sync"
)

// VPP workers can publish out of order. Rule and L7 events also share
// their sequence with conntrack. Never infer one decision from a range.
type decisionSet struct {
	economy        bool
	offsets        []int          // validated RowBinary boundaries shared by INSERT and receipt
	vppRows        map[string]int // sparse worker IDs, checked for uniqueness by collectSpans
	data           []byte
	rules, vpp, l7 int
	count          int
	first, last    int64
}

// Use the very bytes sent to INSERT. Nullable counters must distinguish
// an absent value from a measured zero, including on the reply leg.
func (d *decisionSet) add(e *Event, row []byte) {
	if d.count == 0 || e.At < d.first {
		d.first = e.At
	}
	d.last = max(d.last, e.At)
	d.count++
	if row != nil {
		d.data = append(d.data, row...)
	}
}

var errIncompleteReceipt = errors.New("в ClickHouse отсутствует часть ожидаемых записей")

const expectedSchema = "id String, device String, boot String, namespace String, at_ms Int64, kind String, flow_id String, zone UInt16, src String, dst String, sport UInt16, dport UInt16, reply_src String, reply_dst String, reply_sport UInt16, reply_dport UInt16, proto UInt8, nat UInt8, bytes Nullable(UInt64), packets Nullable(UInt64), reply_bytes Nullable(UInt64), reply_packets Nullable(UInt64), rule String, revision Int64, action String, direction String, in_ifindex UInt32, out_ifindex UInt32"

const receiptFields = `device,boot,namespace,at_ms,toString(kind),flow_id,zone,src,dst,sport,dport,
 reply_src,reply_dst,reply_sport,reply_dport,proto,toUInt8(nat),
 isNull(bytes),ifNull(bytes,0),isNull(packets),ifNull(packets,0),
 isNull(reply_bytes),ifNull(reply_bytes,0),isNull(reply_packets),ifNull(reply_packets,0),
 rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex`

// Send the expected keys as a request-scoped binary table, never as SQL
// literals. Count rows outside the tuple comparison to catch a duplicate
// with an incorrect verdict, even if a correct copy also exists.
func (c *ClickHouse) verifyDecisions(ctx context.Context, d *decisionSet) error {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_, err := writer.CreateFormFile("expected", "expected.bin")
	if err != nil {
		return err
	}
	split := body.Len()
	if err = writer.Close(); err != nil {
		return err
	}
	// Allocate only the multipart envelope. The frozen RowBinary buffer
	// remains immutable until every parallel verification has returned.
	payload := io.MultiReader(bytes.NewReader(body.Bytes()[:split]), bytes.NewReader(d.data), bytes.NewReader(body.Bytes()[split:]))
	params := url.Values{"expected_format": {"RowBinary"}, "expected_structure": {expectedSchema},
		"param_start": {strconv.FormatInt(d.first, 10)}, "param_end": {strconv.FormatInt(d.last, 10)}, "max_threads": {receiptThreads(d.economy)}, "max_execution_time": {"6"}}
	raw, err := c.post(ctx, `SELECT count() AS rows, uniqExact(event_id) AS ids,
 countIf((event_id,`+receiptFields+`) IN (SELECT id,`+receiptFields+` FROM expected)) AS verified
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND event_id IN (SELECT id FROM expected) FORMAT JSONEachRow`, payload, params, 4096, writer.FormDataContentType())
	if err != nil {
		return fmt.Errorf("сверка решений ClickHouse: %w", err)
	}
	var v struct{ Rows, IDs, Verified *int }
	if err = json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if v.Rows == nil || v.IDs == nil || v.Verified == nil {
		return errRow
	}
	// Only a confirmed short result triggers recovery. A timeout or malformed
	// SELECT must not turn a successfully acknowledged INSERT into a resend.
	if *v.Rows >= 0 && *v.Rows < d.count && *v.Rows == *v.IDs && *v.Rows == *v.Verified {
		return fmt.Errorf("%w: %d из %d", errIncompleteReceipt, *v.Rows, d.count)
	}
	if *v.Rows != d.count || *v.IDs != d.count || *v.Verified != d.count {
		return fmt.Errorf("решения ClickHouse: ожидается %d, строк %d, уникальных %d, совпало %d", d.count, *v.Rows, *v.IDs, *v.Verified)
	}
	return nil
}

// collectSpans has checked ID uniqueness across the whole protected flight.
// Use the same time bounds for every part so duplicates across parts remain
// visible. Never advance the single ACK cursor after a partial verification.
func (c *ClickHouse) verifyFlight(ctx context.Context, d *decisionSet, protected bool) (int, error) {
	// Every concurrent SELECT scans the whole flight range. For compact
	// packet rows use larger parts, limiting repeated ClickHouse reads.
	// Wide decision rows still use at most four parallel requests.
	n := min(4, d.count, max((d.count+16383)/16384, (len(d.data)+(4<<20)-1)/(4<<20)))
	if !protected || n <= 1 {
		return 1, c.verifyDecisions(ctx, d)
	}

	parts := make([]decisionSet, n)
	if len(d.offsets) != d.count+1 || d.offsets[0] != 0 || d.offsets[d.count] != len(d.data) {
		return 0, errRow
	}
	for i := range parts {
		lo, hi := d.count*i/n, d.count*(i+1)/n
		parts[i] = decisionSet{economy: d.economy, data: d.data[d.offsets[lo]:d.offsets[hi]], count: hi - lo, first: d.first, last: d.last}
	}
	var wg sync.WaitGroup
	issues := make([]error, n)
	for i := range parts {
		if d.economy {
			issues[i] = c.verifyDecisions(ctx, &parts[i])
		} else {
			wg.Go(func() { issues[i] = c.verifyDecisions(ctx, &parts[i]) })
		}
	}
	wg.Wait()
	return n, errors.Join(issues...)
}

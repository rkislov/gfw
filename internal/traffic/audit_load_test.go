//go:build gfwload

package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This measures metadata delivery, not NIC throughput. Use a fresh offline
// ClickHouse. No NFQUEUE, VPP, hardware or firewall is exercised here.
func TestAuditLoad(t *testing.T) {
	if os.Getenv("GFW_AUDIT_RATE") != "isolated" {
		t.Skip("requires audit-rate.sh")
	}
	c, _, err := LoadFixture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	outage, err := strconv.Atoi("0" + os.Getenv("GFW_AUDIT_OUTAGE_SECONDS"))
	if err != nil || outage > 3600 {
		t.Fatal("outage must be 0..3600 seconds")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute+time.Duration(outage)*time.Second)
	defer cancel()
	db := Connect(Destination{NativePort: os.Getenv("GFW_TEST_NATIVE_PORT"), URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	defer db.Close()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if outage > 0 {
		verifyOutage(t, ctx, c, db, outage)
	}
	width := 2048
	switch os.Getenv("GFW_AUDIT_BATCH") {
	case "256":
		width = 256
	case "4096":
		width = 4096
	case "8192":
		width = 8192
	case "", "2048":
	default:
		t.Fatal("unsupported GFW_AUDIT_BATCH")
	}
	t.Logf("events per WAL commit: %d", width)
	// Include the drain in delivered/s. Measure the continuous writer
	// separately from the half-second stall used by the burst matrix.
	continuous := os.Getenv("GFW_AUDIT_CONTINUOUS") == "1"
	if continuous && os.Getenv("GFW_AUDIT_RATE_MATRIX") == "1" {
		t.Fatal("continuous and matrix are separate scenarios")
	}
	type scenario struct{ mbps, length int }
	cases := []scenario{{1000, 1500}, {10000, 1500}}
	matrix := os.Getenv("GFW_AUDIT_RATE_MATRIX") == "1"
	if continuous {
		cases = []scenario{{7200, 1500}} // offer 600k/s, leaving headroom for the final drain
		t.Log("continuous writer, no artificial ClickHouse pause")
	}
	if os.Getenv("GFW_AUDIT_TARGETS") == "1" {
		if !continuous || matrix {
			t.Fatal("target sweep requires continuous mode only")
		}
		cases = []scenario{{1200, 1500}, {3000, 1500}, {6000, 1500}, {7200, 1500}}
	}
	if matrix {
		cases = nil
		for _, size := range []int{64, 128, 512, 1500} {
			for _, mbps := range []int{1000, 2500, 5000, 10000} {
				cases = append(cases, scenario{mbps, size})
			}
		}
	}
	for _, test := range cases {
		rate, length := test.mbps, test.length
		// About two seconds per target. Never catch up by dropping rows.
		total := int(int64(rate)*2_000_000/int64(length*8)) / width * width
		// Bound disk use for high packet rates. These are offered bursts, not
		// link speed measurements. Report completed rows per wall-clock second.
		if matrix {
			total = min(total, 131072)
		}
		uploaded := make(chan error, 1)
		op, stop := context.WithCancel(ctx)
		start := time.Now()
		go func() {
			uploaded <- drainRate(op, c, db, total, !continuous)
		}()
		var peak int
		block := make([]Event, width)
		bytes, one := uint64(length), uint64(1)
		for n := 0; n < total; n += len(block) {
			at := time.Now().UnixMilli()
			for i := range block {
				e := Event{At: at, Direction: "original", Source: "192.0.2.1", Destination: "198.51.100.2", SourcePort: uint16(10000 + (n+i)/2%50000), DestinationPort: 443, Protocol: 6, FlowID: strconv.Itoa((n + i) / 2), Bytes: &bytes, Packets: &one}
				if i%2 == 1 {
					e.Source, e.Destination = e.Destination, e.Source
					e.SourcePort, e.DestinationPort = e.DestinationPort, e.SourcePort
					e.Direction = "reply"
				}
				block[i] = e
			}
			if err = c.CommitPackets(op, block[:]); err != nil {
				stop()
				<-uploaded
				t.Fatal(err)
			}
			if n%16384 == 0 {
				s, e := c.Status(op)
				if e != nil {
					stop()
					<-uploaded
					t.Fatal(e)
				}
				peak = max(peak, s.Queued)
			}
			deadline := start.Add(time.Duration(int64(n+len(block)) * int64(length) * 8000 / int64(rate)))
			if remaining := time.Until(deadline); remaining > 0 {
				time.Sleep(remaining)
			}
		}
		write := time.Since(start)
		err = <-uploaded
		stop()
		if err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		s, e := c.Status(ctx)
		if e != nil || s.Queued != 0 || s.Evicted != 0 || s.Audit.Rejected != 0 || s.Lost != 0 {
			t.Fatal(s, e)
		}
		check, e := db.CheckAudit(ctx, s.Run, s.AuditWindow)
		if e != nil || !check.Matched {
			t.Fatal(check, e)
		}
		t.Logf("target=%d Mbps length=%d events=%d offered=%d/s WAL=%.0f/s delivered=%.0f/s sampled_peak=%d drain=%v", rate, length, total, rate*1000000/(8*length), float64(total)/write.Seconds(), float64(total)/elapsed.Seconds(), peak, elapsed-write)
	}
	s := c.PacketAuditStats()
	sql := "SELECT count(),uniqExact(event_id),countIf(direction='original'),countIf(direction='reply'),min(toUInt64(substring(event_id,36))),max(toUInt64(substring(event_id,36))) FROM gfw_traffic_v1 WHERE kind='packet'"
	raw, e := db.request(ctx, sql, nil, nil)
	if e != nil || string(raw) != fmt.Sprintf("%d\t%d\t%d\t%d\t1\t%d\n", s.Committed, s.Committed, s.Original, s.Reply, s.Committed) {
		t.Fatal(e, string(raw), s)
	}
	var before int64
	var verified uint64
	var ranges int
	for {
		segments, err := c.AuditSegments(ctx, before)
		if err != nil {
			t.Fatal(err)
		}
		if len(segments) == 0 {
			break
		}
		ranges += len(segments)
		for _, seg := range segments {
			before = seg.ID
			check, err := db.CheckAudit(ctx, seg.Run, seg.Window)
			if err != nil || !check.Matched || !check.DirectionsMatch {
				t.Fatal(check, err)
			}
			verified += check.Unique
		}
	}
	if verified != s.Committed {
		t.Fatal(verified, s.Committed)
	}
	t.Logf("verified %d durable segments", ranges)
	t.Logf("verified rows, IDs, original, reply, first, last: %s", raw)
	verifyReceiptFields(t, ctx, db)
	verifyPath(t, ctx, db)
	verifyVPPTickets(t, ctx, db)
	verifyPacketLookup(t, ctx, db)
	verifyTranslatedLookup(t, ctx, db)
	verifyShortReceipt(t, ctx, db)
}
func drainRate(ctx context.Context, c *Collector, db *ClickHouse, total int, pause bool) error {
	if pause {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	for total > 0 {
		// Wait before sealing the flight. Its size must not change after selection.
		if total > 8192 {
			st, err := c.Status(ctx)
			if err != nil {
				return err
			}
			if st.Queued < 8192 {
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		b, err := c.ExportBulk(ctx)
		if err != nil {
			return err
		}
		if b.Count == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err = db.InsertParallel(ctx, b); err != nil {
			return err
		}
		if err = c.Ack(ctx, b.Cursor); err != nil {
			return err
		}
		total -= b.Count
	}
	return nil
}

// Exercise the real protected FIFO against a refused connection. The test
// runs in a networkless container. Bound the offered load to 256 packets/s.
func verifyOutage(t *testing.T, ctx context.Context, c *Collector, db *ClickHouse, seconds int) {
	t.Helper()
	offline := Connect(Destination{URL: "http://127.0.0.1:1", Database: "default", User: "default"})
	defer offline.Close()
	var cursor int64
	for i := range seconds {
		batch := make([]Event, 256)
		for j := range batch {
			batch[j] = Event{At: time.Now().UnixMilli(), Direction: []string{"original", "reply"}[j%2]}
		}
		if err := c.CommitPackets(ctx, batch); err != nil {
			t.Fatal(err)
		}
		b, err := c.ExportBulk(ctx)
		if err != nil || b.Count != 256 || !b.Protected || (i > 0 && (!b.Replay || cursor != b.Cursor)) {
			t.Fatal("flight changed during outage", i, b.Count, err)
		}
		cursor = b.Cursor
		if err = offline.InsertParallel(ctx, b); err == nil {
			t.Fatal("unexpected ACK")
		}
		if os.Getenv("GFW_AUDIT_COMPRESS_TIME") != "1" {
			time.Sleep(time.Second)
		}
	}
	if err := drainRate(ctx, c, db, seconds*256, true); err != nil {
		t.Fatal(err)
	}
	t.Logf("recovered %d rows after %d refused connections, compressed=%t", seconds*256, seconds, os.Getenv("GFW_AUDIT_COMPRESS_TIME") == "1")
}

func verifyReceiptFields(t *testing.T, ctx context.Context, db *ClickHouse) {
	t.Helper()
	e := Event{Kind: "rule", Action: "accept", Direction: "reply", EventID: "check-receipt", At: time.Now().UnixMilli(), Device: "test", Boot: "boot", Namespace: "ns", Rule: "echo", Trace: traceDigest([]byte("check"))}
	if err := db.InsertBulk(ctx, Bulk{Body: appendRow(nil, &e), Count: 1}); err != nil {
		t.Fatal(err)
	}
	found, err := db.Search(ctx, url.Values{"hours": {"1"}, "trace": {e.Trace}})
	if err != nil || len(found) != 1 || found[0].Trace != e.Trace || found[0].FlowID != "" || found[0].EventID != e.EventID {
		t.Fatal("trace search", len(found), err)
	}
	for _, field := range []string{"same", "device", "boot", "namespace", "counter", "trace", "verdict"} {
		changed := e
		switch field {
		case "device":
			changed.Device = "other"
		case "boot":
			changed.Boot = "other"
		case "namespace":
			changed.Namespace = "other"
		case "counter":
			changed.ReplyPackets = new(uint64)
		case "trace":
			changed.Trace = traceDigest([]byte("wrong"))
		case "verdict":
			changed.Action = "drop"
		}
		var d decisionSet
		d.add(&changed, appendRow(nil, &changed))
		err := db.verifyDecisions(ctx, &d)
		if field == "same" && err != nil || field != "same" && (err == nil || !strings.Contains(err.Error(), "совпало 0")) {
			t.Fatalf("%s: %v", field, err)
		}
	}
	t.Log("verified identity, NULL vs zero, trace and verdict conflicts")
}

func verifyPath(t *testing.T, ctx context.Context, db *ClickHouse) {
	run := strings.Repeat("b", 32)
	now := time.Now().UnixMilli()
	b := Bulk{}
	add := func(id, kind, dir, tag string) {
		if tag != "" {
			tag = traceDigest([]byte(tag))
		}
		e := Event{At: now, EventID: run + "-" + id, Protocol: 6, Kind: kind, Direction: dir, Trace: tag}
		// Include one valid verdict, one missing rule and one unknown action.
		if id == "1" || id == "5" {
			e.Rule, e.Action = "allow-lan", "accept"
		}
		if id == "5" {
			e.Action = "unknown"
		}
		if id == "5" || id == "p-8" || id == "6" {
			e.SourcePort = 1234
		}
		b.Body = appendRow(b.Body, &e)
		b.Count++
	}
	add("p-1", "packet", "original", "a")
	add("1", "rule", "forward", "a")
	add("2", "l7", "forward", "b")
	add("v-1", "vpp", "wan", "b")
	add("p-2", "packet", "reply", "b")
	add("3", "rule", "forward", "b")
	add("p-3", "packet", "reply", "")
	add("p-4", "packet", "original", "c")
	add("p-5", "packet", "original", "d")
	add("4", "rule", "forward", "d")
	add("p-6", "packet", "original", "e")
	add("5", "rule", "forward", "e")
	add("p-7", "packet", "original", "d")
	add("p-8", "packet", "original", "a")
	add("6", "rule", "forward", "a")
	if err := db.InsertBulk(ctx, b); err != nil {
		t.Fatal(err)
	}
	v, err := db.CheckPath(ctx, run, AuditWindow{First: 1, Last: 6, MinMS: now, MaxMS: now})
	if err != nil || v != (PathReport{Packets: 6, InvalidRules: 2, RuleDeficit: 2, TupleMismatch: 1, Rules: 1, SharedTrace: 2, VPP: 1, L7: 1, WrongDirection: 1, NoTrace: 1, MissingRule: 1, Ambiguous: 1}) {
		t.Fatal(v, err)
	}
}

func verifyPacketLookup(t *testing.T, ctx context.Context, db *ClickHouse) {
	t.Helper()
	run := strings.Repeat("c", 32)
	at := time.Now().UnixMilli()
	key := run + "-p-1"
	var ticket uint32
	add := func(id, kind, dir string, stamp int64) {
		e := Event{EventID: run + "-" + id, At: at, Protocol: 17, Kind: kind, Direction: dir, KernelUS: stamp, Ticket: ticket, Trace: traceDigest([]byte("repeat"))}
		if id == "other-zone" {
			e.Zone = 7
		}
		if err := db.InsertBulk(ctx, Bulk{Body: appendRow(nil, &e), Count: 1}); err != nil {
			t.Fatal(err)
		}
	}
	add("p-1", "packet", "original", 100)
	add("1", "rule", "forward", 100)
	add("2", "l7", "forward", 100)
	add("3", "rule", "nat", 100)
	add("p-2", "packet", "original", 101)
	add("4", "rule", "forward", 101)
	check := func(n int) {
		t.Helper()
		events, err := db.Search(ctx, url.Values{"hours": {"1"}, "packet_id": {key}})
		if err != nil || len(events) != n {
			t.Fatal(n, len(events), err)
		}
		for _, e := range events {
			if e.PacketID != key || e.KernelUS != 100 || e.Kind == "packet" && e.EventID != key {
				t.Fatal(e)
			}
		}
	}
	check(4)
	w := AuditWindow{First: 1, Last: 2, MinMS: at, MaxMS: at}
	report, err := db.CheckPath(ctx, run, w)
	if err != nil || report.KernelPairs != 2 || report.Rules != 2 || report.Ambiguous != 0 {
		t.Fatal(report, err)
	}
	add("p-3", "packet", "original", 100)
	check(1)
	report, err = db.CheckPath(ctx, run, AuditWindow{First: 1, Last: 3, MinMS: at, MaxMS: at})
	if err != nil || report.KernelPairs != 1 || report.Ambiguous != 2 || report.RuleDeficit != 1 {
		t.Fatal(report, err)
	}
	run = strings.Repeat("d", 32)
	add("p-1", "packet", "original", 200)
	add("1", "rule", "forward", 201)
	report, err = db.CheckPath(ctx, run, w)
	if err != nil || report.StampMismatch != 1 || report.Ambiguous != 1 || report.Rules != 0 || report.RuleDeficit != 0 {
		t.Fatal(report, err)
	}
	run = strings.Repeat("f", 32)
	key = run + "-p-1"
	add("p-1", "packet", "original", 100)
	add("other-zone", "rule", "forward", 100)
	check(1)
	report, err = db.CheckPath(ctx, run, w)
	if err != nil || report.FlowConflicts != 1 || report.KernelPairs != 0 || report.Rules != 0 || report.Ambiguous != 1 {
		t.Fatal(report, err)
	}
	run = strings.Repeat("e", 32)
	key = run + "-p-1"
	add("p-1", "packet", "original", 100)
	add("1", "rule", "reply", 100)
	add("v-1", "vpp", "wan", 0)
	events, e := db.Search(ctx, url.Values{"hours": {"1"}, "packet_id": {key}})
	if e != nil || len(events) != 2 {
		t.Fatal(events, e)
	}
	for _, event := range events {
		if event.Kind == "rule" || event.Kind == "vpp" && (event.PacketID != "" || event.PacketCandidate != key) {
			t.Fatal(event)
		}
	}
	add("v-2", "vpp", "wan", 0)
	check(1)
	run = strings.Repeat("7", 32)
	key = run + "-p-1"
	ticket = TicketBase
	add("p-1", "packet", "original", 100)
	add("a", "rule", "forward", 101)
	ticket++
	add("p-2", "packet", "original", 100)
	add("b", "rule", "forward", 101)
	report, err = db.CheckPath(ctx, run, w)
	if err != nil || report.TicketPairs != 2 || report.Rules != 2 || report.Ambiguous != 0 {
		t.Fatal(report, err)
	}
	found, err := db.Search(ctx, url.Values{"hours": {"1"}, "packet_id": {key}})
	if err != nil || len(found) != 2 {
		t.Fatal(found, err)
	}
	for _, item := range found {
		if item.Ticket != TicketBase || item.PacketID != key {
			t.Fatal(item)
		}
	}
	add("dup", "rule", "forward", 101)
	report, err = db.CheckPath(ctx, run, w)
	if err != nil || report.TicketPairs != 1 || report.Ambiguous != 1 || report.RuleSurplus != 1 {
		t.Fatal(report, err)
	}
	t.Log("verified paired marks with unequal timestamps and duplicate decision")
	t.Log("verified zone conflict, repeated headers, packet lookup, VPP ambiguity, reply mismatch and ambiguous kernel timestamp")
}

// Simulate a completed INSERT with only the first packet visible. The test
// sets only the local completion marker. Both receipts, the missing-row
// lookup and the corrective INSERT use the real isolated ClickHouse.
func verifyShortReceipt(t *testing.T, ctx context.Context, db *ClickHouse) {
	t.Helper()
	run := strings.Repeat("3", 32)
	at := time.Now().UnixMilli()
	b := Bulk{Count: 2, Protected: true}
	for i, dir := range []string{"original", "reply"} {
		b.Body = appendRow(b.Body, &Event{Kind: "packet", Direction: dir, Action: "observed", At: at, EventID: run + "-p-" + strconv.Itoa(i+1), Ticket: TicketBase + uint32(i), Trace: traceDigest([]byte("repeat"))})
		if i == 0 {
			if err := db.InsertBulk(ctx, Bulk{Count: 1, Body: b.Body}); err != nil {
				t.Fatal(err)
			}
		}
	}
	key := sha256.Sum256(b.Body)
	db.parallel.pending = &key
	db.parallel.pendingReplay = false
	if err := db.InsertParallel(ctx, b); !errors.Is(err, errIncompleteReceipt) {
		t.Fatal("missing reply", err)
	}
	if err := db.InsertParallel(ctx, b); err != nil {
		t.Fatal(err)
	}
	r := db.LastReceipt()
	if r == nil || !r.Replay || r.Resent != 1 || r.Original != 1 || r.Reply != 1 {
		t.Fatal(r)
	}
	t.Log("verified selective repair of one missing reply after a short receipt")
}

func verifyTranslatedLookup(t *testing.T, ctx context.Context, db *ClickHouse) {
	t.Helper()
	run := strings.Repeat("9", 32)
	at := time.Now().UnixMilli()
	base := Event{At: at, Protocol: 17, Zone: 5, Source: "10.1.1.1", Destination: "192.0.2.1", SourcePort: 9876, DestinationPort: 53, KernelUS: 12345, Trace: traceDigest([]byte("translated"))}
	insert := func(e Event, id, kind, dir string) {
		t.Helper()
		e.EventID, e.Kind, e.Direction = run+"-"+id, kind, dir
		if err := db.InsertBulk(ctx, Bulk{Body: appendRow(nil, &e), Count: 1}); err != nil {
			t.Fatal(err)
		}
	}
	insert(base, "p-1", "packet", "original")
	v := base
	v.Source, v.SourcePort, v.KernelUS = "198.51.100.1", 23456, 0
	insert(v, "v-1", "vpp", "wan")
	key := run + "-p-1"
	check := func(want bool) {
		t.Helper()
		rows, err := db.Search(ctx, url.Values{"hours": {"1"}, "packet_id": {key}})
		if err != nil || len(rows) == 0 {
			t.Fatal(err)
		}
		found := false
		for _, e := range rows {
			if e.Zone != base.Zone {
				t.Fatal("wrong zone", e)
			}
			if e.Kind == "vpp" {
				found = true
				if e.PacketID != "" || e.PacketCandidate != key {
					t.Fatal(e)
				}
			}
		}
		if found != want {
			t.Fatal(rows)
		}
	}
	check(false)
	n := base
	n.NAT, n.Action = true, "masquerade"
	n.ReplySource, n.ReplySourcePort = v.Destination, v.DestinationPort
	n.ReplyDestination, n.ReplyDestinationPort = v.Source, v.SourcePort
	n.Zone++
	insert(n, "1", "rule", "nat")
	check(false)
	n.Zone--
	insert(n, "2", "rule", "nat")
	check(true)
	n.ReplyDestinationPort++
	insert(n, "3", "rule", "nat")
	check(false)
}

// A translated tuple is permitted only on the egress leg. Neither a
// changed trace nor an extra VPP event may be counted as an exact match.
func verifyVPPTickets(t *testing.T, ctx context.Context, db *ClickHouse) {
	t.Helper()
	run := strings.Repeat("8", 32)
	at := time.Now().UnixMilli()
	var b Bulk
	for n := 1; n <= 4; n++ {
		serial := strconv.Itoa(n)
		e := Event{EventID: run + "-p-" + serial, At: at, Kind: "packet", Direction: "original", Action: "observed", Ticket: TicketBase + uint32(n), Protocol: 17, Source: "192.0.2.1", Trace: traceDigest([]byte(serial))}
		if n == 2 {
			e.Direction = "reply"
		}
		b.Body = appendRow(b.Body, &e)
		b.Count++
		e.Kind, e.Action, e.Rule, e.EventID = "rule", "accept", "test", run+"-"+serial
		if n != 2 {
			e.Direction = "forward"
		}
		b.Body = appendRow(b.Body, &e)
		b.Count++
		e.Kind, e.Action, e.Direction, e.Source, e.EventID = "vpp", "egress", "wan", "198.51.100.1", run+"-v-"+serial
		if n == 2 {
			e.Direction = "lan"
		}
		if n == 3 {
			e.Trace = traceDigest([]byte("changed"))
		}
		b.Body = appendRow(b.Body, &e)
		b.Count++
		if n == 4 {
			e.EventID = run + "-v-5"
			b.Body = appendRow(b.Body, &e)
			b.Count++
		}
	}
	if err := db.InsertBulk(ctx, b); err != nil {
		t.Fatal(err)
	}
	p, err := db.CheckPath(ctx, run, AuditWindow{MinMS: at, MaxMS: at, First: 1, Last: 4})
	if err != nil || p.VPPOriginal != 1 || p.VPPReply != 1 || p.VPPMarked != 5 || p.VPPConflicts != 3 || p.TicketPairs != 4 {
		t.Fatal(p, err)
	}
	t.Log("verified VPP tickets, translated tuple, corrupted trace and duplicate")
}

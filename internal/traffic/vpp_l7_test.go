package traffic

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dpiFixture(version, action byte) []byte {
	r := make([]byte, 256)
	copy(r, sampleFrame(1))
	r[0] = version
	binary.BigEndian.PutUint16(r[114:], 48)
	if version == 6 {
		binary.BigEndian.PutUint32(r[112:], TicketBase+77)
	}
	if action != 0 {
		r[128], r[129] = action, 32
		copy(r[132:], "DNS")
		copy(r[196:], "Мой DNS")
	}
	return r
}

func TestVPPDPIFrame(t *testing.T) {
	for _, version := range []byte{5, 6} {
		var frame []byte
		for i := range 256 {
			r := dpiFixture(version, byte(i%6))
			r[1] = byte(i % 2)
			frame = append(frame, r...)
		}
		var counts vppCounts
		events, err := decodeVPPFrame(nil, nil, frame, 1000, &counts)
		if err != nil || len(events) != 256 || counts.lan != 128 || counts.denied != 85 {
			t.Fatal(err, len(events), counts)
		}
		clear(frame)
		for i, e := range events {
			code := i % 6
			if e.Rule != "allow-web" || e.L7Action != vppL7Actions[code] || (e.Action == "drop") != (code == 3 || code == 5) {
				t.Fatal(i, e)
			}
			if code == 0 {
				if e.Application != "" || e.L7Ordinal != nil || e.Group != "" || len(strings.Split(e.wireFlow(), "|")) > 9 {
					t.Fatal("unexpected extension", e)
				}
				continue
			}
			if e.Application != "DNS" || e.Group != "Мой DNS" || e.L7Ordinal == nil || *e.L7Ordinal != 32 {
				t.Fatal(i, e)
			}
			ticket := uint32(0)
			if version == 6 {
				ticket = TicketBase + 77
			}
			tag := [16]byte{4, 17, 0, 48}
			if e.Ticket != ticket || e.Trace != traceDigest(tag[:]) {
				t.Fatal(i, e)
			}
			checkVPPFlow(t, e)
		}
	}
	// A fail-closed classifier error can occur without an ACL or trace.
	r := dpiFixture(5, 5)
	r[6], r[129] = 0, 0
	clear(r[48:128])
	clear(r[196:])
	events, err := decodeVPP(r, 1)
	if err != nil || events[0].Action != "drop" || events[0].Rule != "" || events[0].Trace != "" {
		t.Fatal(err, events)
	}
	checkVPPFlow(t, events[0])
	raw, _ := json.Marshal(events[0])
	if !bytes.Contains(raw, []byte(`"l7_ordinal":0`)) {
		t.Fatal(string(raw))
	}
	r = dpiFixture(6, 0)
	r[6] = 2
	events, err = decodeVPP(r, 1)
	if err != nil || events[0].Action != "drop" || events[0].L7Action != "" {
		t.Fatal(err, events)
	}
}

func checkVPPFlow(t *testing.T, e Event) {
	t.Helper()
	raw := appendRow(nil, &e)
	stored, rest, err := readRow(raw)
	if err != nil || len(rest) != 0 || stored.FlowID != e.wireFlow() {
		t.Fatal("RowBinary", err, stored.FlowID)
	}
	v := strings.Split(stored.FlowID, "|")
	if len(v) != 12 || v[2] != e.Application || v[4] != e.Group || v[6] != e.Trace || v[7] != "0" || v[9] != "" || v[10] != e.L7Action || v[11] != strconv.Itoa(int(*e.L7Ordinal)) {
		t.Fatal(v)
	}
	stored.unpackFlow()
	if stored.FlowID != "" || stored.Ticket != e.Ticket || stored.Trace != e.Trace || stored.Application != e.Application || stored.Group != e.Group || stored.L7Action != e.L7Action || stored.L7Ordinal == nil || *stored.L7Ordinal != *e.L7Ordinal || !bytes.Equal(appendRow(nil, &stored), raw) {
		t.Fatal(e, stored)
	}
}

func TestVPPDPIMalformed(t *testing.T) {
	for i, mutate := range []func([]byte){
		func(r []byte) { r[0] = 6 }, func(r []byte) { r[0] = 4 }, func(r []byte) { r[0] = 7 },
		func(r []byte) { r[7] = 2 }, func(r []byte) { r[6] = 2 },
		func(r []byte) { r[6] = 0; clear(r[48:112]) },
		func(r []byte) { r[128] = 0 }, func(r []byte) { r[128] = 6 }, func(r []byte) { r[129] = 33 },
		func(r []byte) { r[129] = 0 }, func(r []byte) { r[130] = 1 }, func(r []byte) { r[131] = 1 },
		func(r []byte) { r[132] = '|' }, func(r []byte) { r[132] = '\n' }, func(r []byte) { r[133] = 0 },
		func(r []byte) { r[132], r[133] = 0xc2, 0xa9 }, func(r []byte) { clear(r[132:196]) },
		func(r []byte) { copy(r[132:], strings.Repeat("x", 64)) },
		func(r []byte) { r[196] = '|' }, func(r []byte) { r[197] = 0xff }, func(r []byte) { r[255] = 1 },
		func(r []byte) { clear(r[196:]) }, func(r []byte) { copy(r[196:], strings.Repeat("x", 60)) },
	} {
		r := dpiFixture(5, 1)
		mutate(r)
		if _, err := decodeVPP(append(dpiFixture(5, 1), r...), 1000); err == nil {
			t.Fatal("accepted invalid second row", i)
		}
	}
	r := dpiFixture(5, 1)
	for _, bad := range [][]byte{r[:128], r[:255], append(r, 0), bytes.Repeat(r, 257)} {
		if _, err := decodeVPP(bad, 1000); err == nil {
			t.Fatal("invalid length", len(bad))
		}
	}
	copy(r[132:], strings.Repeat("x", 63))
	copy(r[196:], strings.Repeat("Ж", 29)+"x")
	events, err := decodeVPP(r, 1000)
	if err != nil {
		t.Fatal(err)
	}
	checkVPPFlow(t, events[0])
}

func TestVPPDPIRing(t *testing.T) {
	if vppRingSize([]byte("GFWdpi1\x20")) != 4*256*256 || vppRingSize([]byte("GFWring\x00")) != 4*256*128 {
		t.Fatal("wrong negotiated size")
	}
	for _, bad := range []string{"GFWdpi1", "GFWdpi1\x21", "GFWdpi1\x01x", "GFWdpi2\x01"} {
		if vppRingSize([]byte(bad)) != 0 {
			t.Fatal(bad)
		}
	}
	mem := make([]byte, dpiRingSize)
	desc := make([]byte, 8)
	for _, seq := range []uint32{1, 2, 3, 4, 5, ^uint32(0)} {
		off := int((seq-1)%4) * 256 * 256
		copy(mem[off:], bytes.Repeat(dpiFixture(5, 1), 256))
		binary.BigEndian.PutUint32(desc, seq)
		binary.BigEndian.PutUint32(desc[4:], 65536)
		got, err := ringFrame(mem, desc, seq)
		if err != nil || len(got) != 65536 || &got[0] != &mem[off] {
			t.Fatal(seq, err)
		}
		for _, bad := range [][]byte{mem[:ringSize], mem[:len(mem)-1], append(mem, 0)} {
			if _, err := ringFrame(bad, desc, seq); err == nil {
				t.Fatal("unexpected mapping")
			}
		}
		for _, size := range []uint32{0, 128, 255, 257, 65537, 65536 + 256} {
			binary.BigEndian.PutUint32(desc[4:], size)
			if _, err := ringFrame(mem, desc, seq); err == nil {
				t.Fatal(size)
			}
		}
		binary.BigEndian.PutUint32(desc[4:], 256)
		for _, v := range []byte{1, 2, 3, 4, 7, 8} {
			mem[off] = v
			if _, err := ringFrame(mem, desc, seq); (err == nil) != (v == 7 && vppIdentityEnabled) {
				t.Fatal("version mismatch", v)
			}
		}
	}
}

func TestVPPDPIWALAndReceipt(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("b", 32)}
	s, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range s.Queues {
		q.SetAuditReady(true)
	}
	for _, id := range []byte{1, 2} {
		row := dpiFixture(6, id+1)
		row[7] = id
		events, err := decodeVPP(row, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.persistVPP(t.Context(), events); err != nil {
			t.Fatal(err)
		}
	}
	for worker, q := range map[byte]*Collector{1: s.alternate, 2: s.egress} {
		b, err := q.ExportBulk(t.Context())
		if err != nil || !b.Protected || b.Count != 1 {
			t.Fatal(err, b.Count)
		}
		var set decisionSet
		if _, err := collectSpans(b, &set); err != nil || set.vpp != 1 || !bytes.Equal(set.data, b.Body) || !strings.Contains(receiptFields, "flow_id") {
			t.Fatal("missing strict witness", err)
		}
		e, _, err := readRow(b.Body)
		if err != nil {
			t.Fatal(err)
		}
		native, err := nativeInput(b)
		if err != nil || native[6].Name != "flow_id" || native[6].Data.(interface{ Row(int) string }).Row(0) != e.FlowID {
			t.Fatal("Native input", err)
		}
		e.unpackFlow()
		if e.L7Action != vppL7Actions[worker+1] || e.Ticket != TicketBase+77 {
			t.Fatal(worker, e)
		}
		checkVPPFlow(t, e)
		have := append(binary.LittleEndian.AppendUint64(nil, 1), 1)
		have = append(have, b.Body...)
		if missing, err := diffRows(b, have); err != nil || missing.Count != 0 {
			t.Fatal(err, missing.Count)
		}
		// A replay with a different application, group, action or ordinal
		// must never count as an already delivered decision.
		for _, key := range []string{"DNS||", "Мой DNS", "||" + e.L7Action + "|", "|32"} {
			wrong := bytes.Clone(have)
			pos := bytes.Index(wrong, []byte(key))
			if pos < 0 {
				t.Fatal(key)
			}
			wrong[pos+1] ^= 1
			if _, err := diffRows(b, wrong); err == nil {
				t.Fatal("accepted divergent receipt", key)
			}
		}
	}
}

func TestVPPDPIQuery(t *testing.T) {
	db := Connect(Destination{URL: "http://localhost"})
	defer db.Close()
	events, err := decodeVPP(dpiFixture(6, 3), 1000)
	if err != nil {
		t.Fatal(err)
	}
	e := events[0]
	db.client.Transport = pathTransport(func(r *http.Request) (*http.Response, error) {
		query := r.URL.Query().Get("query")
		for _, col := range []string{"[3]", "[5]", "[11]", "[12]"} {
			if !strings.Contains(query, "splitByChar('|',flow_id)"+col) {
				t.Fatal(query)
			}
		}
		raw, _ := json.Marshal(Event{Kind: "vpp", FlowID: e.wireFlow(), Action: e.Action, Rule: e.Rule})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	events, err = db.Search(t.Context(), url.Values{"hours": {"1"}, "application": {"DNS"}, "group": {"Мой DNS"}, "l7_action": {"drop"}, "l7_ordinal": {"32"}})
	if err != nil || len(events) != 1 || events[0].L7Action != "drop" || events[0].Application != "DNS" || events[0].Ticket != TicketBase+77 || events[0].Group != "Мой DNS" {
		t.Fatal(err, events)
	}
}

func TestVPPDPIIsolatedClickHouse(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_VPP_DPI_TEST") != "1" {
		t.Skip("requires disposable ClickHouse")
	}
	db := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	defer db.Close()
	ctx := t.Context()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := decodeVPP(dpiFixture(6, 2), time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	e := events[0]
	e.EventID = "isolated-vpp-dpi-" + strconv.FormatInt(e.At, 10)
	b := Bulk{Body: appendRow(nil, &e), Count: 1, Protected: true}
	if err := db.InsertBulk(ctx, b); err != nil {
		t.Fatal(err)
	}
	var set decisionSet
	if _, err := collectSpans(b, &set); err != nil {
		t.Fatal(err)
	}
	if err := db.verifyDecisions(ctx, &set); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Search(ctx, url.Values{"hours": {"1"}, "event_id": {e.EventID}, "application": {"DNS"}, "l7_action": {"log"}, "l7_ordinal": {"32"}})
	if err != nil || len(rows) != 1 || rows[0].wireFlow() != e.wireFlow() {
		t.Fatal(err, rows)
	}
	changed := e
	changed.L7Action = "allow"
	var mismatch decisionSet
	mismatch.add(&changed, appendRow(nil, &changed))
	if err := db.verifyDecisions(ctx, &mismatch); err == nil {
		t.Fatal("confirmed changed L7 action")
	}
}

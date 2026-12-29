package traffic

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestReplayPartialAndConflicts(t *testing.T) {
	a := Event{EventID: "a", At: 1, Kind: "rule", Action: "drop", NAT: true, ReplyDestinationPort: 443}
	b := Event{EventID: "b", At: 1, Kind: "rule", Action: "accept"}
	both := Bulk{Body: appendRow(appendRow(nil, &a), &b), Count: 2, Protected: true, Replay: true}
	response := func(events ...Event) []byte {
		data := binary.LittleEndian.AppendUint64(nil, uint64(len(events)))
		data = binary.AppendUvarint(data, uint64(len(events)))
		for i := range events {
			data = appendRow(data, &events[i])
		}
		return data
	}
	missing, err := diffRows(both, response(b))
	if err != nil || missing.Count != 1 || !bytes.Equal(missing.Body, appendRow(nil, &a)) {
		t.Fatal(missing, err)
	}
	if m, err := diffRows(both, response(b, a)); err != nil || m.Count != 0 {
		t.Fatal(m, err)
	}
	bad := a
	bad.ReplyDestinationPort = 8443
	for _, data := range [][]byte{nil, response(b, b), response(bad), response(Event{EventID: "extra"}), response(a)[:10], append(response(b), 0)} {
		if _, err := diffRows(both, data); err == nil {
			t.Fatal("accepted inconsistent receipt")
		}
	}
}

func TestNativePortAndRows(t *testing.T) {
	d := Destination{URL: "https://clickhouse.example:8443", NativePort: "9440", Database: "gfw"}
	opts, err := d.nativeOptions()
	if err != nil || opts.TLS == nil || opts.TLS.ServerName != "clickhouse.example" || opts.Address != "clickhouse.example:9440" {
		t.Fatal(err)
	}
	for _, port := range []string{"0", "-1", "09000", "65536", "9000/", "host:9000"} {
		d.NativePort = port
		if d.Validate() == nil {
			t.Fatal(port)
		}
	}
	b := Bulk{Body: appendRow(nil, &Event{EventID: "x", At: 1}), Count: 1}
	cols, err := nativeInput(b)
	if err != nil || len(cols) != 28 {
		t.Fatal(len(cols), err)
	}
	for _, col := range cols {
		if col.Data.Rows() != 1 {
			t.Fatal(col.Name)
		}
	}
	b.Body = append(b.Body, 1)
	if _, err = nativeInput(b); err == nil {
		t.Fatal("accepted trailing byte")
	}
}

func TestVPPGroupCommit(t *testing.T) {
	c, _ := testSpool(t)
	c.SetAuditReady(true)
	frames := make(chan vppFrame, 33)
	results := make(chan error, 33)
	for i := range cap(frames) {
		frames <- vppFrame{events: []Event{{Kind: "vpp", At: 1, Rule: fmt.Sprint(i), Action: "drop"}}, result: results}
	}
	close(frames)
	c.writeVPP(t.Context(), frames)
	if len(results) != 33 {
		t.Fatal("missing ACK")
	}
	for range 33 {
		if e := <-results; e != nil {
			t.Fatal(e)
		}
	}
	b, err := c.ExportBulk(t.Context())
	if err != nil || !b.Protected || b.Count != 33 {
		t.Fatal(b.Count, err)
	}
	for i := range b.Count {
		e, next, err := readRow(b.Body)
		if err != nil || e.Rule != fmt.Sprint(i) || e.EventID != fmt.Sprintf("test-v-%d", i+1) {
			t.Fatal(e, err)
		}
		b.Body = next
	}
	c.SetAuditReady(false)
	frames = make(chan vppFrame, 1)
	frames <- vppFrame{events: []Event{{Kind: "vpp", At: 1}}, result: results}
	close(frames)
	c.writeVPP(t.Context(), frames)
	if <-results == nil {
		t.Fatal("acknowledged with audit off")
	}
}

func TestProtectedIdentifiers(t *testing.T) {
	e := Event{EventID: "collision", Kind: "rule", At: 123}
	b := Bulk{Count: 2, Body: appendRow(appendRow(nil, &e), &e), Protected: true}
	if _, err := collectSpans(b, &decisionSet{}); err == nil {
		t.Fatal("duplicate id accepted")
	}
	b.Replay, b.Protected = true, false
	if err := new(ClickHouse).InsertParallel(t.Context(), b); err == nil {
		t.Fatal("replay of unprotected batch")
	}
}

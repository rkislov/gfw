package traffic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTraceNATAndWireVersions(t *testing.T) {
	ip := make([]byte, 48)
	copy(ip, []byte{0x45, 0, 0, 48, 1, 2, 0, 0, 64, 17})
	ip[23] = 53
	ip[28], ip[29] = 0xab, 0xcd
	id := HeaderTrace(ip)
	if len(id) != 32 {
		t.Fatal(id)
	}
	ip[8]--
	ip[10], ip[12], ip[20], ip[26] = 2, 192, 42, 99
	if HeaderTrace(ip) != id {
		t.Fatal("lost after SNAT")
	}
	row := append(vppFixture(), make([]byte, 80)...)
	row[0] = 3
	copy(row[112:], []byte{4, 17, 0, 48, 1, 2, 0, 0, 0xab, 0xcd})
	events, err := decodeVPP(row, 1)
	if err != nil || events[0].Trace != id {
		t.Fatal(events, err)
	}
	row[113] = 6
	if _, err = decodeVPP(row, 1); err == nil {
		t.Fatal("wrong protocol")
	}
	ip[30] = 128
	if HeaderTrace(ip) == id {
		t.Fatal("DNS QR")
	}
	ip[6] = 32
	if HeaderTrace(ip) != "" {
		t.Fatal("fragment")
	}
	for i := range ip {
		_ = HeaderTrace(ip[:i])
	}
	v6 := make([]byte, 60)
	v6[0], v6[5], v6[6] = 0x60, 20, 6
	a := HeaderTrace(v6)
	v6[44]++
	if a == "" || HeaderTrace(v6) == a || HeaderTrace(v6[:50]) != "" {
		t.Fatal("tcp sequence/truncation")
	}
}

func TestTracePreservesFlow(t *testing.T) {
	for _, e := range []Event{
		{Kind: "l7", FlowID: "123|TLS|HTTPS|Web|group|user", Trace: traceDigest([]byte("abc"))},
		{Kind: "packet", FlowID: "123", Trace: traceDigest([]byte("abc"))},
		{Kind: "vpp", Trace: traceDigest([]byte("xyz"))},
		{Kind: "l7", FlowID: "123|TLS|HTTPS|Web|group|user|suffix"},
	} {
		wire := appendRow(nil, &e)
		got, tail, err := parseRow(wire, true)
		if err != nil || len(tail) != 0 || !bytes.Equal(appendRow(nil, &got), wire) {
			t.Fatal(got, err)
		}
		got.unpackFlow()
		if got.Trace != e.Trace || e.Kind != "vpp" && got.FlowID != "123" {
			t.Fatal(got)
		}
		if got.Kind == "l7" && (got.Application != "HTTPS" || got.Group != "group" || got.Trace != "" && got.User != "user" || got.Trace == "" && got.User != "user|suffix") {
			t.Fatal(got)
		}
	}
}

type shortExtent struct{}

func (shortExtent) WriteAt(p []byte, _ int64) (int, error) { return len(p) - 1, nil }
func TestParallelSegment(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "segment")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var want []byte
	var blocks []walBlock
	for i := 1; i < 40; i++ {
		data := bytes.Repeat([]byte{byte(i)}, i*71)
		want = append(want, data...)
		blocks = append(blocks, walBlock{data: data})
	}
	if err = reserveSegment(f, int64(len(want))); err != nil {
		t.Fatal(err)
	}
	if err = writeExtents(t.Context(), f, blocks); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("reassembly", err)
	}
	if !errors.Is(writeExtents(t.Context(), shortExtent{}, blocks), io.ErrShortWrite) {
		t.Fatal("short write accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(writeExtents(ctx, f, blocks), context.Canceled) {
		t.Fatal("cancelled write accepted")
	}
}

// A protected odd-sized flight must not create a full part and a one-row tail.
// Wide rows must also split before the 8192-row threshold.
func TestProtectedPartBalance(t *testing.T) {
	for _, tc := range []struct{ count, padding int }{{partRows + 1, 0}, {5001, 900}} {
		var starts [2]atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			first, _, err := readRow(raw)
			if err != nil {
				t.Error(err)
				return
			}
			index := 0
			if first.EventID != "0" {
				index = 1
			}
			start := index * ((tc.count + 1) / 2)
			starts[index].Add(1)
			end := min(tc.count, start+(tc.count+1)/2)
			for i := start; i < end; i++ {
				event, next, err := readRow(raw)
				if err != nil || event.EventID != strconv.Itoa(i) {
					t.Errorf("unexpected row %d: %v", i, err)
					return
				}
				raw = next
			}
			if len(raw) != 0 {
				t.Error("unexpected tail")
			}
		}))
		batch := Bulk{Protected: true, Count: tc.count}
		padding := strings.Repeat("x", tc.padding)
		for i := range tc.count {
			batch.Body = appendRow(batch.Body, &Event{EventID: strconv.Itoa(i), FlowID: padding})
		}
		db := Connect(Destination{URL: server.URL})
		err := db.insertParts(t.Context(), batch)
		db.Close()
		server.Close()
		if err != nil || starts[0].Load() != 1 || starts[1].Load() != 1 {
			t.Fatalf("unbalanced %d: %v", tc.count, err)
		}
	}
}

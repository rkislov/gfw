package traffic

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

func TestWalkExportMatchesDecoded(t *testing.T) {
	zero, count, udp := uint64(0), uint64(4), uint8(17)
	events := []Event{
		{Kind: "packet", EventID: "packet", Direction: "reply"},
		{Kind: "rule", EventID: "", Action: "accept"},
		{Kind: "rule", EventID: "deny", Action: "drop", Rule: "deny", Direction: "input", Source: "192.0.2.7"},
		{Kind: "destroy", EventID: "ct", Protocol: 17, ReplySource: "2001:db8::4", ReplyDestinationPort: 443, Packets: &zero, ReplyPackets: &count, NAT: true},
		{Kind: "vpp", EventID: "vpp", Direction: "wan"},
		{Kind: "l7", EventID: "l7"},
		{Kind: "rule", EventID: "reverse", Direction: "reply", Action: "accept", Rule: "allow", SourcePort: 443, Source: "2001:db8::5", Protocol: 17},
		{Kind: "update", EventID: "update", Protocol: 6, DestinationPort: 443},
	}
	b := Bulk{Count: len(events)}
	for i := range events {
		b.Body = appendRow(b.Body, &events[i])
	}
	decoded, err := b.Decode()
	if err != nil {
		t.Fatal(err)
	}
	for _, filter := range []ExportFilter{
		{Conntrack: []string{"destroy", "update"}, NFLOG: []string{"accept", "drop"}},
		{Conntrack: []string{"destroy"}, NFLOG: []string{"accept"}, Rule: "allow", Direction: "forward", Protocol: &udp, IP: "2001:db8::/32", Port: 443},
		{NFLOG: []string{"drop"}, Rule: "deny", Direction: "input", IP: "::ffff:192.0.2.7"},
		{Conntrack: []string{"destroy"}, Port: 22},
	} {
		match, err := filter.Compile()
		if err != nil {
			t.Fatal(err)
		}
		var want, got []Event
		for _, event := range decoded {
			if event.EventID != "" && match(event) {
				want = append(want, event)
			}
		}
		err = b.WalkExport(t.Context(), filter, func(e Event) error {
			got = append(got, e)
			return nil
		})
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("filter %+v got %+v want %+v err %v", filter, got, want, err)
		}
	}
}

func TestWalkExportRejectsBrokenBulk(t *testing.T) {
	f := ExportFilter{NFLOG: []string{"drop"}}
	row := appendRow(nil, &Event{Kind: "rule", EventID: "a", Action: "drop"})
	visit := func(Event) error { return nil }
	for _, broken := range []Bulk{
		{Count: -1}, {Count: BulkSize + 1}, {Count: 1, Body: row[:len(row)-1]},
		{Count: 1, Body: append(row, 0)}, {Count: 2, Body: row},
	} {
		if err := broken.WalkExport(t.Context(), f, visit); !errors.Is(err, errRow) {
			t.Fatalf("expected invalid row, got %v", err)
		}
	}
	b := Bulk{Count: 2, Body: append(row, row...)}
	want := errors.New("stop")
	n := 0
	if err := b.WalkExport(t.Context(), f, func(Event) error { n++; return want }); err != want || n != 1 {
		t.Fatal(n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.WalkExport(ctx, f, visit); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Compare the previous SIEM selection loop and the streaming loop using
// the same 32K-row mixed traffic batch. Excludes INSERT and network I/O.
func BenchmarkSIEMSelection(b *testing.B) {
	bulk := Bulk{Count: BulkSize}
	for i := range bulk.Count {
		e := Event{Kind: "rule", Action: "accept", Source: "192.0.2.13", Destination: "192.0.2.14", Rule: "gateway",
			EventID: "11111111111111111111111111111111-" + strconv.Itoa(i), Device: "tgw", Boot: "session", Namespace: "net1", Direction: "forward"}
		if i%2 == 0 {
			e.Kind, e.Action, e.Direction = "packet", "observed", "original"
		} else if i%100 == 1 {
			e.Action = "drop"
		}
		bulk.Body = appendRow(bulk.Body, &e)
	}
	b.Run("drops", func(b *testing.B) {
		benchmarkSIEMSelection(b, bulk, ExportFilter{NFLOG: []string{"drop"}}, 328)
	})
	b.Run("all-rules", func(b *testing.B) {
		benchmarkSIEMSelection(b, bulk, ExportFilter{NFLOG: []string{"drop", "accept"}}, BulkSize/2)
	})
}

func benchmarkSIEMSelection(b *testing.B, bulk Bulk, filter ExportFilter, want int) {
	for _, mode := range []string{"decode", "stream"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(bulk.Body)))
			for b.Loop() {
				n := 0
				if mode == "decode" {
					match, err := filter.Compile()
					if err != nil {
						b.Fatal(err)
					}
					events, err := bulk.Decode()
					if err != nil {
						b.Fatal(err)
					}
					for _, e := range events {
						if e.EventID != "" && match(e) {
							n++
						}
					}
				} else if err := bulk.WalkExport(b.Context(), filter, func(Event) error { n++; return nil }); err != nil {
					b.Fatal(err)
				}
				if n != want {
					b.Fatal(n)
				}
			}
		})
	}
}

package traffic

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// Fixed packet groups, a real synchronous FULL commit and all ledger checks.
// Periodic ACKs outside the timer keep long runs within the shared budget.
func BenchmarkStrictWALGroup(b *testing.B) {
	for _, size := range []int{128, 512, 2048} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c := journalParent(b)
			set, err := c.OpenPacketLanes(2)
			if err != nil {
				b.Fatal(err)
			}
			defer set.Close()
			q := set.Queues[0]
			q.device = "0123456789abcdef0123456789abcdef"
			q.boot = "fe63aa1f-d1b1-42b0-94cc-1bfc91636e54"
			q.namespace = "net:[4026531840]"
			events := journalPackets(size)
			for i := range events {
				e := &events[i]
				e.Source, e.Destination = "192.0.2.1", "198.51.100.2"
				e.SourcePort, e.DestinationPort, e.Protocol = 14231, 443, 6
				e.Rule = "allow-forward-https"
				if i%2 != 0 {
					e.Direction = "reply"
				}
			}
			ctx := b.Context()
			pending := 0
			b.ReportAllocs()
			for b.Loop() {
				if err := q.CommitPackets(ctx, events); err != nil {
					b.Fatal(err)
				}
				pending += size
				if pending >= 262144 {
					b.StopTimer()
					for pending > 0 {
						bulk, err := q.ExportBulk(ctx)
						if err != nil || !bulk.Protected || bulk.Count == 0 {
							b.Fatal("invalid protected group", bulk.Count, err)
						}
						if err := q.Ack(ctx, bulk.Cursor); err != nil {
							b.Fatal(err)
						}
						pending -= int(bulk.Count)
					}
					b.StartTimer()
				}
			}
			b.ReportMetric(float64(size)*float64(b.N)/b.Elapsed().Seconds(), "events/s")
		})
	}
}

// Separate RowBinary CPU and allocation cost from the variability of fsync.
func BenchmarkWALGroupEncoding(b *testing.B) {
	events := journalPackets(512)
	for i := range events {
		e := &events[i]
		e.Kind, e.Action = "packet", "observed"
		e.Device, e.Boot, e.Namespace = strings.Repeat("a", 32), strings.Repeat("b", 36), "net:[4026531840]"
		e.EventID = fmt.Sprintf("%s-p-%d", e.Device, i+1)
		e.Source, e.Destination = "192.0.2.1", "198.51.100.2"
		e.SourcePort, e.DestinationPort, e.Protocol = 14231, 443, 6
		e.Rule = "allow-forward-https"
	}
	for _, reuse := range []bool{false, true} {
		b.Run(fmt.Sprintf("reuse=%t", reuse), func(b *testing.B) {
			var slots [][]byte
			if reuse {
				slots = make([][]byte, 1)
			}
			b.ReportAllocs()
			for b.Loop() {
				blocks := encodeWAL(events, false, slots)
				if len(blocks) != 1 || blocks[0].count != len(events) {
					b.Fatal("invalid group")
				}
			}
		})
	}
}

func TestWALScratchFlightAndSuffix(t *testing.T) {
	for _, mode := range []string{"inline", "workers"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("GFW_PACKET_WAL", mode)
			c := journalParent(t)
			lanes, err := c.OpenPacketLanes(2)
			if err != nil {
				t.Fatal(err)
			}
			defer lanes.Close()
			q := lanes.Queues[0]
			ctx := t.Context()
			var first Bulk
			var want []byte
			for i, size := range []int{2049, 13, 4096, 513} {
				events := journalPackets(size)
				for j := range events {
					events[j].Rule = fmt.Sprintf("group-%d", i)
					if j%2 == 1 {
						events[j].Direction = "reply"
					}
				}
				if err = q.CommitPackets(ctx, events); err != nil {
					t.Fatal(err)
				}
				for j := range events {
					want = appendRow(want, &events[j])
				}
				if i == 0 {
					first, err = q.ExportBulk(ctx)
					if err != nil || first.Replay || first.Count != size || !first.Protected {
						t.Fatal("missing initial flight", first.Count, err)
					}
				}
			}
			again, err := q.ExportBulk(ctx)
			if err != nil || !again.Replay || first.Cursor != again.Cursor || !bytes.Equal(first.Body, again.Body) || !bytes.HasPrefix(want, again.Body) {
				t.Fatal("scratch reuse corrupted the pinned flight", err)
			}
			if err = q.Ack(ctx, again.Cursor); err != nil {
				t.Fatal(err)
			}
			rest, err := q.ExportBulk(ctx)
			if err != nil || rest.Replay || !rest.Protected || !bytes.Equal(rest.Body, want[len(first.Body):]) {
				t.Fatal("suffix differs from canonical RowBinary", err)
			}
		})
	}
}

func TestWALScratchRetentionLimit(t *testing.T) {
	var scratch walScratch
	data := encodeWAL([]Event{{Rule: strings.Repeat("x", 257<<10)}}, false, scratch[:])
	if len(data[0].data) <= 256<<10 || cap(scratch[0]) > 256<<10 {
		t.Fatal("oversized buffer retained")
	}
}

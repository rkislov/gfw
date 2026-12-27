package traffic

import (
	"path/filepath"
	"testing"
)

func BenchmarkSpoolBulk(b *testing.B) {
	for _, k := range []struct {
		name string
		n    int
	}{{"steady", 512}, {"burst", BulkSize}} {
		b.Run(k.name, func(b *testing.B) {
			db, reader, err := openSpool(filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			defer reader.Close()
			c := Collector{db: db, reader: reader}
			batch := make([]Event, k.n)
			for i := range batch {
				batch[i] = Event{Kind: "rule", Device: "0123456789abcdef0123456789abcdef", EventID: "1123456789abcdef1123456789abcdef-123456", Boot: "aafdd84d-d3ed-4bd0-9248-c213c44fa51d", Namespace: "net:[4026531840]", Source: "192.0.2.1", Destination: "198.51.100.1", Protocol: 6, DestinationPort: 443, Action: "accept", Rule: "lanToInet", Direction: "forward"}
			}
			if err = c.appendBatch(b.Context(), batch, false); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				out, e := c.PeekBulk(b.Context(), BulkSize)
				if e != nil || out.Count != k.n {
					b.Fatal(e, out.Count)
				}
			}
		})
	}
}

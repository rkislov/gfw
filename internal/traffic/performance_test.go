package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkClickHouseBatch(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	defer srv.Close()
	c := Connect(Destination{URL: srv.URL, Database: "test"})
	batch := Batch{Events: make([]Event, BatchSize)}
	for i := range batch.Events {
		batch.Events[i] = Event{Source: "192.0.2.1", Destination: "192.0.2.2", Kind: "rule", Action: "drop", Rule: "demo", Direction: "input", Protocol: 6, DestinationPort: 443}
	}
	b.ReportAllocs()
	for b.Loop() {
		if e := c.Insert(b.Context(), batch); e != nil {
			b.Fatal(e)
		}
	}
}

package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestParallelRetriesOnlyMissingPart(t *testing.T) {
	var calls [3]atomic.Int32
	both := make(chan struct{})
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
		id, _ := strconv.Atoi(first.EventID)
		index := id / partRows
		n := calls[index].Add(1)
		if index == 0 && n == 1 {
			select {
			case <-both:
			case <-time.After(3 * time.Second):
				t.Error("inserts did not overlap")
			}
		}
		if index == 1 && n == 1 {
			close(both)
			w.WriteHeader(503)
		}
	}))
	defer server.Close()
	c := Connect(Destination{URL: server.URL})
	b := Bulk{Count: partRows*2 + 1}
	for i := range b.Count {
		b.Body = appendRow(b.Body, &Event{EventID: strconv.Itoa(i)})
	}
	if c.InsertParallel(t.Context(), b) == nil || calls[2].Load() != 0 {
		t.Fatal("partial success accepted")
	}
	if err := c.InsertParallel(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int32{1, 2, 1} {
		if got := calls[i].Load(); got != want {
			t.Fatal(i, got)
		}
	}
	b.Body = b.Body[:len(b.Body)-1]
	if c.InsertParallel(t.Context(), b) == nil || calls[0].Load() != 1 {
		t.Fatal("truncated batch inserted")
	}
}

func TestShortIncompleteFlight(t *testing.T) {
	b := Bulk{Count: 2, Body: appendRow(nil, &Event{EventID: "x"})}
	if err := new(ClickHouse).InsertParallel(t.Context(), b); err != errRow {
		t.Fatal(err)
	}
}

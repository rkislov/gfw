package traffic

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReceiptRequiredAfterSuccessfulInsert(t *testing.T) {
	run := strings.Repeat("a", 32)
	var b Bulk
	for i := range 4 {
		dir := "original"
		if i == 0 || i == 3 {
			dir = "reply"
		}
		b.Body = appendRow(b.Body, &Event{Kind: "packet", Direction: dir, EventID: fmt.Sprintf("%s-p-%d", run, i+1), At: 5000})
		b.Body = appendRow(b.Body, &Event{Kind: "rule", At: 5001})
		b.Count += 2
	}
	var attempts, inserts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			inserts.Add(1)
			return
		}
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 2:
			fmt.Fprint(w, `{"rows":4,"ids":4,"original":2,"reply":2,"reply_sum":5,"offsets":[1,2]}`)
		case 3:
			fmt.Fprint(w, `{"rows":4,"ids":3,"original":2,"reply":2,"reply_sum":5,"offsets":[0,3]}`)
		default:
			fmt.Fprint(w, `{"rows":4,"ids":4,"original":2,"reply":2,"reply_sum":5,"offsets":[3,0]}`)
		}
	}))
	defer server.Close()
	client := Connect(Destination{URL: server.URL})
	for range 3 {
		if client.InsertParallel(t.Context(), b) == nil || client.LastReceipt() != nil {
			t.Fatal("unconfirmed write accepted")
		}
	}
	if e := client.InsertParallel(t.Context(), b); e != nil {
		t.Fatal(e)
	}
	if inserts.Load() != 1 {
		t.Fatalf("replayed INSERT %d times", inserts.Load())
	}
	if receipt := client.LastReceipt(); receipt == nil || receipt.Original != 2 || receipt.Reply != 2 || receipt.Windows != 1 {
		t.Fatal(receipt)
	}
}

func TestSeparateRunsAndGaps(t *testing.T) {
	var b Bulk
	for _, id := range []string{"a", "a", "b"} {
		b.Count++
		b.Body = appendRow(b.Body, &Event{Kind: "packet", Direction: "reply", EventID: fmt.Sprintf("%s-p-%d", strings.Repeat(id, 32), b.Count*3), At: 5000})
	}
	spans, e := collectSpans(b, &decisionSet{})
	if e != nil || len(spans) != 3 {
		t.Fatal(spans, e)
	}
}

func TestDecisionReceiptRejectsWrongVerdicts(t *testing.T) {
	var inserts, checks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			inserts.Add(1)
			return
		}
		file, _, err := r.FormFile("expected")
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		defer file.Close()
		if r.URL.Query().Get("expected_format") != "RowBinary" {
			t.Error("wrong wire format")
		}
		switch checks.Add(1) {
		case 1:
			fmt.Fprint(w, `{"rows":3,"ids":3,"verified":2}`)
		case 2:
			fmt.Fprint(w, `{"rows":4,"ids":3,"verified":3}`)
		default:
			fmt.Fprint(w, `{"rows":3,"ids":3,"verified":3}`)
		}
	}))
	defer server.Close()
	b := Bulk{Protected: true}
	for i, kind := range []string{"rule", "l7", "vpp"} {
		b.Count++
		b.Body = appendRow(b.Body, &Event{At: 1000, EventID: fmt.Sprint(i), Kind: kind, Rule: "a", Action: "drop", Direction: "forward"})
	}
	c := Connect(Destination{URL: server.URL})
	for range 2 {
		if err := c.InsertParallel(t.Context(), b); err == nil {
			t.Fatal("unverified verdict accepted")
		}
	}
	if err := c.InsertParallel(t.Context(), b); err != nil || inserts.Load() != 1 {
		t.Fatal(err, inserts.Load())
	}
}

func TestProtectedLostInsertResponse(t *testing.T) {
	var inserts atomic.Int32
	b := Bulk{Protected: true, Count: 1, Body: appendRow(nil, &Event{At: 1, Kind: "packet", Direction: "reply", EventID: strings.Repeat("a", 32) + "-p-1"})}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasPrefix(q.Get("query"), "INSERT"):
			inserts.Add(1)
			w.WriteHeader(503)
		case q.Get("wanted_format") == "RowBinary":
			w.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1})
			w.Write(b.Body)
		case q.Get("expected_format") == "RowBinary":
			fmt.Fprint(w, `{"rows":1,"ids":1,"verified":1}`)
		default:
			t.Error("unexpected query")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	c := Connect(Destination{URL: server.URL})
	defer c.Close()
	if err := c.InsertParallel(t.Context(), b); err == nil {
		t.Fatal("premature ACK")
	}
	if err := c.InsertParallel(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if r := c.LastReceipt(); inserts.Load() != 1 || r == nil || !r.Replay || r.Parts != 0 || r.Resent != 0 {
		t.Fatal(r, inserts.Load())
	}
}

func TestShortReceiptRepairsOnlyMissingReply(t *testing.T) {
	var inserts, checks, queries atomic.Int32
	row := func(dir, seq string) []byte {
		return appendRow(nil, &Event{At: 1, Kind: "packet", Direction: dir, EventID: strings.Repeat("b", 32) + "-p-" + seq})
	}
	original, reply := row("original", "1"), row("reply", "2")
	b := Bulk{Protected: true, Count: 2, Body: append(append([]byte{}, original...), reply...)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasPrefix(q.Get("query"), "INSERT"):
			want := b.Body
			if inserts.Add(1) > 1 {
				want = reply
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(got, want) {
				t.Error("wrong insert", err, len(got), len(want))
			}
		case q.Get("wanted_format") == "RowBinary":
			queries.Add(1)
			w.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1})
			w.Write(original)
		case q.Get("expected_format") == "RowBinary":
			switch checks.Add(1) {
			case 1:
				fmt.Fprint(w, `{}`)
			case 2:
				fmt.Fprint(w, `{"rows":1,"ids":1,"verified":1}`)
			default:
				fmt.Fprint(w, `{"rows":2,"ids":2,"verified":2}`)
			}
		default:
			t.Error("unexpected query")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	c := Connect(Destination{URL: server.URL})
	defer c.Close()
	for range 2 {
		if err := c.InsertParallel(t.Context(), b); err == nil || c.LastReceipt() != nil || queries.Load() != 0 || inserts.Load() != 1 {
			t.Fatal("premature ACK or replay", err)
		}
	}
	if err := c.InsertParallel(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if r := c.LastReceipt(); r == nil || !r.Replay || r.Resent != 1 || r.Original != 1 || r.Reply != 1 || queries.Load() != 1 || inserts.Load() != 2 {
		t.Fatal(r)
	}
}

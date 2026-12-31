package traffic

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Verify both the SQL seek key and the stable lower edge. Arrivals with the
// same millisecond but a greater ID must not move any row to the next page.
func TestJournalCursor(t *testing.T) {
	now := time.Now().UnixMilli()
	calls := make(chan url.Values, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		calls <- q
		top := 201
		if q.Get("param_id") == "id-102" {
			top = 101
		}
		for i := top; i > top-101; i-- {
			fmt.Fprintf(w, "{\"event_id\":\"id-%03d\",\"at_ms\":%d}\n", i, now)
		}
	}))
	defer srv.Close()
	db := Connect(Destination{URL: srv.URL})
	input := url.Values{"hours": {"24"}, "pagination": {"cursor"}, "q": {"TCP"}}
	first, err := db.SearchPage(t.Context(), input)
	if err != nil || len(first.Events) != 100 || first.StartCursor == "" || first.NextCursor == "" || first.Events[99].EventID != "id-102" {
		t.Fatal(err, len(first.Events))
	}
	q := <-calls
	if !strings.Contains(q.Get("query"), "FINAL PREWHERE") || strings.Contains(q.Get("query"), "OFFSET") || q.Get("param_quick") != "6" {
		t.Fatal(q)
	}
	input.Set("cursor", first.NextCursor)
	input.Set("page", "2")
	second, err := db.SearchPage(t.Context(), input)
	if err != nil || len(second.Events) != 100 || second.Events[0].EventID != "id-101" || second.StartCursor != "" {
		t.Fatal(err, len(second.Events))
	}
	q = <-calls
	if q.Get("param_id") != "id-102" || q.Get("param_edge") != strconv.FormatInt(now, 10) || !strings.Contains(q.Get("query"), "at_ms <= {edge:Int64} AND (at_ms,event_id) < ") || strings.Contains(q.Get("query"), "OFFSET") {
		t.Fatal(q)
	}
	for _, test := range []struct{ k, v string }{{"page", "3"}, {"cursor", ""}, {"cursor", "ABC"}, {"cursor", strings.Repeat("x", 1025)}, {"q", "UDP"}, {"hours", "48"}, {"pagination", ""}} {
		orig := input.Get(test.k)
		input.Set(test.k, test.v)
		if _, err = db.SearchPage(t.Context(), input); err == nil {
			t.Fatal("unbound cursor", test)
		}
		input.Set(test.k, orig)
	}
	if len(calls) != 0 {
		t.Fatal("invalid cursors reached ClickHouse")
	}
	input.Set("page", "1")
	input.Set("cursor", first.StartCursor)
	back, err := db.SearchPage(t.Context(), input)
	if err != nil || back.NextCursor != first.NextCursor || back.StartCursor != first.StartCursor {
		t.Fatal("did not return to first page", err)
	}
	q = <-calls
	if q.Get("param_id") != "id-201" || !strings.Contains(q.Get("query"), "(at_ms,event_id) <= ") {
		t.Fatal(q)
	}
}

func TestJournalSparseAndLegacy(t *testing.T) {
	calls := make(chan url.Values, 6)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		calls <- q
		at := time.Now().UnixMilli() - 100000
		start, _ := strconv.ParseInt(q.Get("param_since"), 10, 64)
		if start < at {
			_ = json.NewEncoder(w).Encode(Event{At: at, EventID: "old"})
		}
	}))
	defer srv.Close()
	db := Connect(Destination{URL: srv.URL})
	input := url.Values{"hours": {"12"}, "pagination": {"cursor"}, "filter": {"action:eq:drop"}}
	p, err := db.SearchPage(t.Context(), input)
	if err != nil || len(p.Events) != 1 || p.Events[0].EventID != "old" || p.NextCursor != "" || len(calls) != 2 {
		t.Fatal(p, err, len(calls))
	}
	q1, q2 := <-calls, <-calls
	if q1.Get("param_since") == q2.Get("param_since") || q1.Get("param_f0") != "drop" || q2.Get("param_f0") != "drop" {
		t.Fatal(q1, q2)
	}
	input.Set("filter", "packet_id:eq:"+strings.Repeat("a", 30)+"03-p-1")
	if _, err = db.SearchPage(t.Context(), input); err != nil || len(calls) != 1 {
		t.Fatal(err, len(calls))
	}
	if q := (<-calls).Get("query"); !strings.Contains(q, "substring({f0:String},1,30)") {
		t.Fatal("cross-lane decisions are invisible")
	}
	input.Del("pagination")
	input.Set("page", "42")
	input.Del("filter")
	if _, err = db.Search(t.Context(), input); err != nil || len(calls) != 1 || !strings.Contains((<-calls).Get("query"), "LIMIT 101 OFFSET 4100") {
		t.Fatal("legacy offset", err)
	}
}

func TestJournalIsolatedClickHouse(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_JOURNAL_TEST") != "1" {
		t.Skip("requires disposable ClickHouse")
	}
	db := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	defer db.Close()
	ctx := t.Context()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	var events []Event
	for i := 1; i <= 203; i++ {
		e := Event{At: now, EventID: fmt.Sprintf("page-%03d", i), Device: "journal", Kind: "rule", Action: "accept"}
		if i <= 2 {
			e.At -= 30000
		}
		events = append(events, e, e)
	}
	if err := db.Insert(ctx, Batch{Events: events}); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"pagination": {"cursor"}, "hours": {"1"}, "device": {"journal"}}
	var start string
	count := 0
	for page := 1; page <= 3; page++ {
		q.Set("page", strconv.Itoa(page))
		p, err := db.SearchPage(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if page == 1 {
			start = p.StartCursor
			newer := Event{At: now, EventID: "page-999", Device: "journal", Kind: "rule"}
			if err = db.Insert(ctx, Batch{Events: []Event{newer}}); err != nil {
				t.Fatal(err)
			}
		}
		for _, e := range p.Events {
			if e.EventID != fmt.Sprintf("page-%03d", 203-count) {
				t.Fatal(page, count, e.EventID)
			}
			count++
		}
		if (p.NextCursor != "") != (page < 3) {
			t.Fatal(page, p.NextCursor)
		}
		q.Set("cursor", p.NextCursor)
	}
	if count != 203 {
		t.Fatal(count)
	}
	q.Set("page", "1")
	q.Set("cursor", start)
	p, err := db.SearchPage(ctx, q)
	if err != nil || len(p.Events) != 100 || p.Events[0].EventID != "page-203" {
		t.Fatal("back", err, len(p.Events))
	}
	// NFLOG and VPP are emitted by the parent run, the packet by a lane.
	prefix := strings.Repeat("d", 30)
	key := prefix + "03-p-1"
	packet := Event{At: now, EventID: key, Kind: "packet", Direction: "original", Protocol: 17, Source: "192.0.2.1", Destination: "198.51.100.1", Ticket: TicketBase, Trace: strings.Repeat("f", 32)}
	rule, egress := packet, packet
	rule.EventID, rule.Kind, rule.Direction = prefix+"fc-1", "rule", "forward"
	egress.EventID, egress.Kind, egress.Direction = prefix+"fc-v-1", "vpp", "wan"
	if err = db.Insert(ctx, Batch{Events: []Event{packet, rule, egress}}); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"hours": {"1"}, "packet_id": {key}, "pagination": {"cursor"}}
	p, err = db.SearchPage(ctx, query)
	if err != nil || len(p.Events) != 3 {
		t.Fatal("missing parent events", err, p.Events)
	}
	packet.EventID = prefix + "01-p-1"
	if err = db.Insert(ctx, Batch{Events: []Event{packet}}); err != nil {
		t.Fatal(err)
	}
	p, err = db.SearchPage(ctx, query)
	if err != nil || len(p.Events) != 1 || p.Events[0].EventID != key {
		t.Fatal("ambiguous sibling", err, p.Events)
	}

	// In single-queue mode, a similar run prefix alone is insufficient.
	packet.EventID = prefix + "fc-p-1"
	if err = db.Insert(ctx, Batch{Events: []Event{packet}}); err != nil {
		t.Fatal(err)
	}
	found, err := db.Search(ctx, url.Values{"hours": {"1"}, "packet_id": {packet.EventID}})
	if err != nil || len(found) != 3 {
		t.Fatal("missing single-queue decisions", err, found)
	}
	for _, item := range found {
		if !strings.HasPrefix(item.EventID, prefix+"fc-") {
			t.Fatal("other run", item.EventID)
		}
	}
}

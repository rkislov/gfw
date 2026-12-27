package traffic

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestL7IsolatedClickHouse(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_NAT_TEST") != "1" {
		t.Skip("requires disposable ClickHouse")
	}
	ctx := t.Context()
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	if e := c.Init(ctx); e != nil {
		t.Fatal(e)
	}
	h, _ := natPair()
	h.Device, h.EventID, h.Kind, h.Action, h.FlowID, h.At = "dpi", "dpi", "l7", "limit", "id|TLS|YouTube|Media|Медиа|alice", time.Now().UnixMilli()
	if e := c.Insert(ctx, Batch{Events: []Event{h}}); e != nil {
		t.Fatal(e)
	}
	q, _ := url.ParseQuery("hours=1&kind=l7&filter=application:eq:YouTube&user=alice&flow_id=id")
	rows, e := c.Search(ctx, q)
	if e != nil || len(rows) != 1 || rows[0].User != "alice" || rows[0].Group != "Медиа" || rows[0].Application != "YouTube" {
		t.Fatalf("%v %v", rows, e)
	}
	for key, label := range map[string]string{"user_app": "alice · YouTube", "client_app": h.Source + " · YouTube", "decision": fmt.Sprintf("%d · %s · Медиа · limit", h.Revision, h.Rule), "application": "YouTube", "category": "Media", "group": "Медиа", "verdict": "limit"} {
		args, _ := url.ParseQuery("mode=l7&field=" + key + "&minutes=60&limit=10&sort=events")
		r, e := c.Report(ctx, args)
		if e != nil || len(r.Data) != 1 || r.Data[0].Label != label || r.Totals.Events != 1 {
			t.Fatalf("%v %v", r, e)
		}
		args.Set("trend", "1")
		args.Set("label", label)
		if r, e = c.Report(ctx, args); e != nil || r.Totals.Events != 1 {
			t.Fatalf("trend %v %v", r, e)
		}
	}
}

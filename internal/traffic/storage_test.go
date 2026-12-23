package traffic

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStorageAndRetention(t *testing.T) {
	if r := parseRetention(ddl); r == nil || r.FlowDays != 30 || r.RuleDays != 90 {
		t.Fatal(r)
	}
	if parseRetention("TTL custom") != nil {
		t.Fatal("custom policy must be left alone")
	}
	var updates int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		switch {
		case strings.Contains(q, "system.tables"):
			fmt.Fprint(w, `{"total_rows":100,"total_bytes":22,"create_table_query":"TTL toDateTime(intDiv(at_ms, 1000)) + toIntervalDay(if(kind = 'rule', 90, 30))"}`)
		case strings.Contains(q, "system.disks"):
			w.WriteHeader(403)
		case strings.HasPrefix(q, "ALTER TABLE "):
			updates++
			if !strings.Contains(q, "if(kind='rule',60,15)") || r.URL.Query().Get("materialize_ttl_after_modify") != "0" {
				t.Error(q)
			}
		default:
			t.Error(q)
		}
	}))
	defer srv.Close()
	c := Connect(Destination{URL: srv.URL, Database: "gfw"})
	ctx := context.Background()
	s, err := c.Storage(ctx)
	if err != nil || s.Rows != 100 || s.Disk != nil || s.Retention == nil || s.Retention.FlowDays != 30 {
		t.Fatal(s, err)
	}
	for _, bad := range []Retention{{0, 1}, {365, 366}, {-1, 15}} {
		if c.SetRetention(ctx, bad) == nil {
			t.Fatal(bad)
		}
	}
	if err = c.SetRetention(ctx, Retention{30, 90}); err != nil {
		t.Fatal(err)
	}
	if err = c.SetRetention(ctx, Retention{15, 60}); err != nil {
		t.Fatal(err)
	}
	if updates != 1 {
		t.Fatal(updates)
	}
}

func TestQueueCapacity(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec(spoolSchema)
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{db: db, reader: db}
	ctx := context.Background()
	if c.SetQueueLimit(ctx, 9999) == nil || c.SetQueueLimit(ctx, 10000001) == nil {
		t.Fatal("bounds")
	}
	if err = c.SetQueueLimit(ctx, 10001); err != nil {
		t.Fatal(err)
	}
	if err = c.appendBatch(ctx, make([]Event, 10002), false); err != nil {
		t.Fatal(err)
	}
	if err = c.SetQueueLimit(ctx, 10000); err != ErrQueueLimit {
		t.Fatal(err)
	}
	if _, err = db.Exec(spoolSchema); err != nil {
		t.Fatal(err)
	}
	s, err := c.Status(ctx)
	if err != nil || s.Capacity != 10001 || s.Evicted != 1 || s.Queued != 10001 {
		t.Fatal(s, err)
	}
	b, err := c.Peek(ctx)
	if err != nil || b.Cursor != BatchSize+1 {
		t.Fatal(b.Cursor, err)
	}
	if err = c.Ack(ctx, b.Cursor); err != nil {
		t.Fatal(err)
	}
	if err = c.SetQueueLimit(ctx, 10000); err != nil {
		t.Fatal(err)
	}
	s, err = c.Status(ctx)
	if err != nil || s.Queued != 10001-BatchSize || s.Evicted != 1 {
		t.Fatal(s, err)
	}
}

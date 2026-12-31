package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestTrafficEventsJournalPagination(t *testing.T) {
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := time.Now().UnixMilli()
		for i := 101; i > 0; i-- {
			fmt.Fprintf(w, "{\"event_id\":\"e-%03d\",\"at_ms\":%d}\n", i, at)
		}
	}))
	defer ch.Close()
	c := traffic.Connect(traffic.Destination{URL: ch.URL})
	defer c.Close()
	s := &Server{traffic: &trafficManager{client: c, initialized: true}}
	get := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.trafficEvents(w, httptest.NewRequest(http.MethodGet, "/api/v1/traffic/events?hours=1"+query, nil))
		return w
	}
	var legacy []traffic.Event
	if w := get(""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &legacy) != nil || len(legacy) != 101 {
		t.Fatal("expected legacy array", w.Code)
	}
	var page traffic.JournalPage
	if w := get("&pagination=cursor"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Events) != 100 || page.NextCursor == "" || page.StartCursor == "" {
		t.Fatal("cursor page", w.Code)
	}
	if w := get("&pagination=cursor&page=2"); w.Code != 422 {
		t.Fatal("missing cursor", w.Code)
	}
	if w := get("&pagination=cursor&page=2&cursor=" + page.NextCursor); w.Code != 200 {
		t.Fatal("valid cursor", w.Code)
	}
}

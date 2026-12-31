package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestJournalDeliveryIssue(t *testing.T) {
	m := &trafficManager{}
	m.journalErrors[4] = "WAL 4"
	m.lastError = ackError
	if m.deliveryIssueLocked() != ackError {
		t.Fatal("lost primary error")
	}
	m.lastError = ""
	if m.deliveryIssueLocked() != "WAL 4" {
		t.Fatal("primary recovery masked a secondary failure")
	}
	m.journalErrors[4] = ""
	if m.deliveryIssueLocked() != "" {
		t.Fatal("stale journal error")
	}
}

func TestJournalLayout(t *testing.T) {
	h := make(http.Header)
	if l, e := parseJournalLayout(h, 0); e != nil || l.writers != 0 {
		t.Fatal("legacy collector", e)
	}
	if _, e := parseJournalLayout(h, 1); e == nil {
		t.Fatal("downgrade accepted")
	}
	h.Set("X-GFW-Mode", traffic.Economy)
	h.Set("X-GFW-Writer", "1")
	h.Set("X-GFW-Writers", "7")
	h.Set("X-GFW-Run", strings.Repeat("a", 32))
	if l, e := parseJournalLayout(h, 1); e != nil || l.writers != 7 || !l.economy {
		t.Fatal(l, e)
	}
	for key, value := range map[string]string{"X-GFW-Writer": "2", "X-GFW-Writers": "12", "X-GFW-Run": "?other"} {
		bad := h.Clone()
		bad.Set(key, value)
		if _, e := parseJournalLayout(bad, 1); e == nil {
			t.Fatal("invalid header", key)
		}
	}
}

func TestJournalWriterRequiresMatchingEpochAndLane(t *testing.T) {
	run := strings.Repeat("c", 32)
	unexpected := func(http.ResponseWriter, *http.Request) { t.Error("unexpected write") }
	s := deliveryServer(t, unexpected, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("run") != run || q.Get("writer") != "2" {
			t.Error(q)
		}
		h := w.Header()
		h.Set("X-GFW-Writer", "2")
		h.Set("X-GFW-Writers", "4")
		h.Set("X-GFW-Run", strings.Repeat("a", 32))
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-GFW-Count", "0")
		h.Set("X-GFW-Cursor", "0")
		h.Set("Content-Length", "0")
	}, unexpected)
	if _, err := s.readWriter(t.Context(), &traffic.Batch{}, 2, run, false); err == nil {
		t.Fatal("wrong run")
	}
}
func TestAuditCheckSelectsPacketJournal(t *testing.T) {
	run := strings.Repeat("c", 32)
	unexpected := func(http.ResponseWriter, *http.Request) { t.Error("unexpected write") }
	st := traffic.Status{Run: strings.Repeat("b", 32), Audit: traffic.AuditStats{Ready: true, Queues: 2}, Journals: []traffic.JournalStatus{
		{Writer: 1}, {Writer: 2, Run: run, AuditWindow: traffic.AuditWindow{First: 1, Last: 2, Original: 1, Reply: 1, MinMS: 10, MaxMS: 15, ReplySum: 2}}, {Writer: 3}}}
	s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("param_prefix") != run+"-p-" {
			t.Error("wrong writer")
		}
		w.Write([]byte(`{"rows":2,"ids":2,"original":1,"reply":1,"reply_sum":2}`))
	}, unexpected, unexpected, st)
	for key, want := range map[string]int{"": 200, "?writer=2": 200, "?writer=3": 400, "?writer=1": 409, "?writer=-1": 400, "?writer=x": 400} {
		w := httptest.NewRecorder()
		s.trafficAuditCheck(w, httptest.NewRequest("GET", "/api/v1/traffic/audit-check"+key, nil))
		if w.Code != want {
			t.Errorf("%s %d vs %d: %s", key, w.Code, want, w.Body.String())
		}
	}
}

package traffic

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditLedger(t *testing.T) {
	var l auditLedger
	batch := make([]Event, auditSpan)
	for i := range batch {
		batch[i] = Event{At: int64(i + 1), Direction: "original"}
	}
	l.record(auditSpan, batch)
	l.record(2*auditSpan, batch)
	l.record(2*auditSpan+1, []Event{{At: 12, Direction: "reply"}})
	w := l.snapshot()
	if w.First != auditSpan+1 || w.Last != 2*auditSpan+1 || w.MinMS != 1 || w.MaxMS != auditSpan || w.Original != auditSpan || w.Reply != 1 {
		t.Fatal(w)
	}
	l.record(2*auditSpan+3, []Event{{At: 10, Direction: "reply"}})
	if w = l.snapshot(); w.Last != w.First || w.Original != 0 || w.Reply != 1 {
		t.Fatal(w)
	}
}
func TestAuditCheck(t *testing.T) {
	run := strings.Repeat("a", 32)
	for _, tt := range []struct {
		n, ids, o, r int
		ok           bool
	}{{4, 4, 3, 1, true}, {4, 3, 3, 1, false}, {4, 4, 2, 2, false}, {3, 3, 2, 1, false}, {5, 4, 4, 1, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if q.Get("param_prefix") != run+"-p-" || q.Get("param_high") != "11" || q.Get("param_low") != "8" {
				t.Error("wrong serial range")
			}
			fmt.Fprintf(w, `{"rows":%d,"ids":%d,"original":%d,"reply":%d}`, tt.n, tt.ids, tt.o, tt.r)
		}))
		c := Connect(Destination{URL: srv.URL})
		w := AuditWindow{First: 8, Last: 11, Original: 3, Reply: 1, MinMS: 1, MaxMS: 2}
		got, err := c.CheckAudit(t.Context(), run, w)
		if err != nil || got.Matched != tt.ok {
			t.Fatal(got, err)
		}
		if _, err = c.CheckAudit(t.Context(), "", w); err == nil {
			t.Fatal("empty run")
		}
		srv.Close()
	}
}

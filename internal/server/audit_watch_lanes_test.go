package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func sampleLanes() traffic.Status {
	group := strings.Repeat("a", 30)
	window := traffic.AuditWindow{First: 1, Last: 2, Original: 2, MinMS: 10000, MaxMS: 11000, Directions: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}
	return traffic.Status{
		Run: group + "ab", Audit: traffic.AuditStats{Ready: true, Queues: 3}, Evicted: 17,
		Journals: []traffic.JournalStatus{
			{Writer: 1, Run: group + "01", AuditWindow: window},
			{Writer: 2, Run: group + "02"},
			{Writer: 3, Run: group + "03", AuditWindow: window},
			// Even an unexpected nonempty output window must never be sampled.
			{Writer: 4, Run: group + "09", AuditWindow: window},
		},
	}
}

func TestAuditWatchRoundRobin(t *testing.T) {
	st := sampleLanes()
	var watch auditWatch
	var history trafficManager
	for tick, writer := range []int{1, 3, 1} {
		lane := st.Journals[writer-1]
		if tick == 2 {
			st.Evicted++
		}
		noWrite := func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected write"); w.WriteHeader(500) }
		s := deliveryWithStatus(t, func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if prefix := q.Get("param_prefix"); prefix != "" {
				if prefix != lane.Run+"-p-" {
					t.Error("wrong serial prefix", prefix)
				}
				io.WriteString(w, `{"rows":2,"ids":2,"original":2}`)
				return
			}
			if q.Get("param_run") != lane.Run+"-" || q.Get("param_group") != st.Run[:30] {
				t.Error("cross-hook scope", q.Get("param_run"), q.Get("param_group"))
			}
			if strings.Contains(q.Get("query"), "count() AS observations") {
				io.WriteString(w, `{"observations":4}`)
				return
			}
			io.WriteString(w, `{"packets":2,"rules":2,"kernel_pairs":2,"original_pairs":2}`)
		}, noWrite, noWrite, st)
		got := s.sampleTraffic(t.Context(), s.traffic.client, &watch)
		want := "paired"
		if tick == 2 {
			want = "errors"
		}
		if got.State != want || got.Writer != writer || got.WriterRun != lane.Run || got.Run != st.Run {
			t.Fatalf("tick %d, want writer %d and %s, got %+v", tick, writer, want, got)
		}
		got.At = int64(tick + 1)
		history.recordSample(got)
		if len(history.integrity) != tick+1 || history.integrity[tick].Writer != writer {
			t.Fatal("sibling sample lost", history.integrity)
		}
	}
	history.recordSample(auditSample{At: 4, Run: strings.Repeat("b", 32)})
	if len(history.integrity) != 1 {
		t.Fatal("mixed collector runs", history.integrity)
	}
}

func TestAuditWatchLaneWindows(t *testing.T) {
	st := sampleLanes()
	var watch auditWatch
	st.Journals[2].AuditWindow.MaxMS = 12000
	watch.nextJournal(st)
	st.Journals[2].AuditWindow.MaxMS = 14000
	writer, now, prev, ok := watch.nextJournal(st)
	if !ok || writer != 3 || prev.Run != now.Run || prev.Window.MaxMS != 12000 || now.Window.MaxMS != 14000 {
		t.Fatal("lane snapshot mixed", writer, now, prev)
	}
	for i := range st.Audit.Queues {
		st.Journals[i].AuditWindow = traffic.AuditWindow{}
	}
	if writer, _, _, ok := watch.nextJournal(st); !ok || writer != 0 {
		t.Fatal("empty NFQUEUEs", writer, ok)
	}
	st = sampleLanes()
	watch.nextJournal(st)
	st.Run = st.Run[:30] + "fe"
	st.Evicted++
	if writer, _, prev, ok := watch.nextJournal(st); !ok || writer != 1 || prev.Run != "" || watch.evictionDelta(st.Evicted) != 0 {
		t.Fatal("restart retained previous window or evictions", writer, prev)
	}
	st.Journals[0].Run = strings.Repeat("c", 32)
	if _, _, _, ok := watch.nextJournal(st); ok {
		t.Fatal("accepted a journal from a different collector")
	}
	st = sampleLanes()
	st.Journals = st.Journals[:1]
	if _, _, _, ok := watch.nextJournal(st); ok {
		t.Fatal("accepted incomplete list of journals")
	}
}

package traffic

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type pathTransport func(*http.Request) (*http.Response, error)

func (f pathTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPathDeadlineIsolation(t *testing.T) {
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	initial := c.client.Timeout
	var calls int
	c.client.Transport = pathTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		deadline, ok := r.Context().Deadline()
		remaining := time.Until(deadline)
		if !ok || calls == 1 && remaining < 45*time.Second || calls == 2 && remaining > time.Second {
			t.Fatalf("call %d has %s remaining", calls, remaining)
		}
		if r.URL.Query().Get("max_execution_time") != "45" {
			t.Fatal("missing server bound")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	run := strings.Repeat("a", 32)
	w := AuditWindow{First: 1, Last: 1, MinMS: 10000, MaxMS: 10000}
	if _, err := c.CheckPath(context.Background(), run, w); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := c.CheckPath(short, run, w); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || c.client.Timeout != initial {
		t.Fatal("changed write deadline or skipped query")
	}
}

func TestPathPartitions(t *testing.T) {
	for _, fail := range []bool{false, true} {
		c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
		var calls int
		c.client.Transport = pathTransport(func(r *http.Request) (*http.Response, error) {
			q := r.URL.Query()
			if q.Get("param_parts") != "2" || q.Get("param_part") != strconv.Itoa(calls%2) {
				t.Fatalf("bad partition %d", calls)
			}
			raw := `{"packets":1,"rules":1,"vpp_marked":1}`
			if calls < 2 {
				if !strings.Contains(q.Get("query"), "cityHash64(splitByChar('|',flow_id)[7])") {
					t.Fatal("header partition missing")
				}
			} else {
				if !strings.Contains(q.Get("query"), "ticket % {parts:UInt64}") {
					t.Fatal("ticket partition missing")
				}
				raw = `{"vpp_original":1,"vpp_reply":0,"vpp_conflicts":0}`
			}
			calls++
			if fail && calls == 2 {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})
		report, err := c.CheckPath(t.Context(), strings.Repeat("a", 32), AuditWindow{First: 1, Last: 17000, MinMS: 10000, MaxMS: 10000})
		if fail {
			if err == nil || report.Packets != 0 || calls != 2 {
				t.Fatal("accepted incomplete report", report, err)
			}
		} else if err != nil || calls != 4 || report.Packets != 2 || report.VPPOriginal != 2 || report.Rules != 2 {
			t.Fatal(calls, report, err)
		}
	}
}

func TestPathLegacyQueueSkew(t *testing.T) {
	for _, skew := range []int{0, -2000, -4008, 4008} {
		for _, missing := range []bool{false, true} {
			c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
			run := strings.Repeat("a", 30) + "04"
			w := AuditWindow{First: 100, Last: 100, MinMS: 10000, MaxMS: 10000}
			var counts, bounds, joins int
			c.client.Transport = pathTransport(func(r *http.Request) (*http.Response, error) {
				q := r.URL.Query()
				if q.Get("param_low") != "100" || q.Get("param_high") != "100" {
					t.Fatal("serial range changed")
				}
				raw := ""
				switch {
				case strings.Contains(q.Get("query"), "min(kernel_ms)"):
					bounds++
					if q.Get("param_prefix") != run+"-p-" || q.Get("param_start") != "10000" || q.Get("param_end") != "10000" {
						t.Fatal("wrong legacy range", q)
					}
					stamp := strconv.Itoa(10000 + skew)
					raw = `{"first_ms":` + stamp + `,"last_ms":` + stamp + `}`
				case strings.Contains(q.Get("query"), "count() AS observations"):
					counts++
					raw = `{"observations":1}`
				default:
					joins++
					if joins > 1 && (q.Get("param_start") != strconv.Itoa(8000+min(0, skew)) || q.Get("param_end") != strconv.Itoa(12000+max(0, skew))) {
						t.Fatal("window not expanded to measured bounds")
					}
					if joins == 1 || missing {
						raw = `{"packets":1,"missing_rule":1,"rule_deficit":1}`
					} else {
						raw = `{"packets":1,"rules":1,"ticket_pairs":1}`
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
			})
			p, err := c.CheckLanePath(t.Context(), run, w)
			c.Close()
			attempts := 1
			if skew < -2000 || skew > 2000 {
				attempts++
			}
			if err != nil || bounds != 1 || joins != attempts || counts != attempts || p.Packets != 1 || (p.MissingRule == 1) != (missing || attempts == 1) || p.TicketPairs+p.MissingRule != 1 {
				t.Fatal(skew, missing, counts, bounds, joins, p, err)
			}
		}
	}
}

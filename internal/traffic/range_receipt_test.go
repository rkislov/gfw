package traffic

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRangeReceipt(t *testing.T) {
	run := strings.Repeat("a", 32)
	body := appendRow(nil, &Event{EventID: run + "-p-1", At: 123, Kind: "packet", Direction: "reply", Rule: "r"})
	changed := bytes.Clone(body)
	changed[len(body)-1] ^= 1
	for name, data := range map[string][]byte{"ok": body, "changed": changed, "truncated": body[:len(body)-1], "duplicate": bytes.Repeat(body, 2)} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if q.Get("param_low") != "1" || q.Get("param_high") != "1" || q.Get("param_prefix") != run+"-p-" {
					t.Error("invalid receipt parameters")
				}
				w.Write(data)
			}))
			defer server.Close()
			c := Connect(Destination{URL: server.URL, Database: "default"})
			ok, err := c.rangeReceipt(t.Context(), span{run: run, AuditWindow: AuditWindow{MinMS: 123, MaxMS: 123, First: 1, Last: 1}}, Bulk{Protected: true, Count: 1, Body: body})
			if err != nil || ok != (name == "ok") {
				t.Fatal(ok, err)
			}
		})
	}
}

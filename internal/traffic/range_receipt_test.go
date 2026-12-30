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
			ok, err := c.rangeReceipt(t.Context(), span{run: run, AuditWindow: AuditWindow{MinMS: 123, MaxMS: 123, First: 1, Last: 1}}, Bulk{Protected: true, Count: 1, Body: body}, []int{0, len(body)})
			if err != nil || ok != (name == "ok") {
				t.Fatal(ok, err)
			}
		})
	}
}

func TestReceiptPermutation(t *testing.T) {
	run := strings.Repeat("a", 32)
	row := func(id string) []byte {
		return appendRow(nil, &Event{EventID: run + "-p-" + id, At: 123, Kind: "packet", Direction: "reply"})
	}
	a, b := row("1"), row("2")
	bulk := Bulk{Count: 2, Body: append(bytes.Clone(a), b...)}
	s := span{run: run, AuditWindow: AuditWindow{First: 1, Last: 2}}
	offsets := []int{0, len(a), len(a) + len(b)}
	raw := append(bytes.Clone(b), a...)
	corrupt := bytes.Clone(raw)
	corrupt[len(b)-1] ^= 1
	for name, data := range map[string][]byte{"reordered": raw, "duplicate": bytes.Repeat(a, 2), "corrupt": corrupt, "truncated": raw[:len(raw)-1], "missing": a, "wrong": append(row("3"), a...)} {
		if matchPacketRows(data, bulk, s, offsets) != (name == "reordered") {
			t.Error(name)
		}
	}
}

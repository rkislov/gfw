package traffic

import (
	"strconv"
	"testing"
)

func BenchmarkNativeAudit(b *testing.B) {
	bulk := Bulk{Count: 16384}
	for i := range bulk.Count {
		e := Event{Kind: "packet", Action: "observed", Direction: "reply", EventID: "abcdabcdabcdabcdabcdabcdabcdabcd-p-" + strconv.Itoa(i+1), At: 100, Device: "test", Boot: "test", Namespace: "lab"}
		bulk.Body = appendRow(bulk.Body, &e)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(bulk.Body)))
	for b.Loop() {
		if _, err := nativeInput(bulk); err != nil {
			b.Fatal(err)
		}
	}
}

func TestAuditValuesRoundTrip(t *testing.T) {
	for _, value := range []string{"packet", "rule", "vpp", "l7", "original", "reply", "observed", "accept", "drop", "lan", "wan", "forward", "other action", ""} {
		raw := []byte(value)
		got := auditValue(raw)
		clear(raw)
		if got != value {
			t.Fatalf("got %q, want %q", got, value)
		}
	}
}

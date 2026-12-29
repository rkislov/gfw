package ids

import (
	"net/url"
	"testing"
	"time"
)

func TestPacketAlerts(t *testing.T) {
	db, e := openEvents(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	q := url.Values{"at_ms": {"1800000000000"}, "src": {"192.0.2.1"}, "dst": {"192.0.2.2"}, "sport": {"12345"}, "dport": {"443"}, "proto": {"TCP"}}
	p, e := ParsePacketQuery(q)
	if e != nil {
		t.Fatal(e)
	}
	var alerts []Alert
	for _, dt := range []int64{-2001, -2000, 0, 2000, 2001} {
		alerts = append(alerts, Alert{Protocol: "TCP", Src: p.Dst, Dst: p.Src, SrcPort: 443, DstPort: 12345, At: time.UnixMilli(p.At + dt).UTC().Format(time.RFC3339Nano)})
	}
	for range 120 {
		a := alerts[2]
		a.SrcPort = 444
		alerts = append(alerts, a)
	}
	if e = writeEvents(db, alerts); e != nil {
		t.Fatal(e)
	}
	got, e := packetAlerts(db, p)
	if e != nil || len(got) != 3 || got[0].ID != 4 || got[2].ID != 2 {
		t.Fatal(got, e)
	}
	q.Set("sport", "65536")
	if _, e = ParsePacketQuery(q); e == nil {
		t.Fatal("invalid port")
	}
}

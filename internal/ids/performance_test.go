package ids

import (
	"strings"
	"testing"
)

func BenchmarkFileIOCValidation(b *testing.B) {
	hash := strings.Repeat("a", 64)
	f := FileIOC{Snapshot: hash, Lists: map[string]string{"sha256": strings.Repeat(hash+"\n", 100000)}}
	b.ReportAllocs()
	for b.Loop() {
		if err := f.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkSuricataAlerts(b *testing.B) {
	db, err := openEvents(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	alerts := make([]Alert, 64)
	for i := range alerts {
		alerts[i] = Alert{SID: 1, Message: "test", Src: "192.0.2.1", Dst: "192.0.2.2", Action: "allowed"}
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := writeEvents(db, alerts); err != nil {
			b.Fatal(err)
		}
	}
}

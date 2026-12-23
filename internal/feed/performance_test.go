package feed

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkXDPPrefixValidation(b *testing.B) {
	f := Filter{SHA256: strings.Repeat("a", 64)}
	for i := 0; i < 180000; i++ {
		f.Values = append(f.Values, fmt.Sprintf("10.%d.%d.%d/32", i>>16, i>>8&255, i&255))
	}
	b.ReportAllocs()
	for b.Loop() {
		if e := f.Validate("ip"); e != nil {
			b.Fatal(e)
		}
	}
}

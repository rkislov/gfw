package feed

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkXDPFilter(b *testing.B) {
	f := Filter{SHA256: strings.Repeat("a", 64)}
	for i := range 100000 {
		f.Values = append(f.Values, fmt.Sprintf("10.%d.%d.%d/32", i>>16, (i>>8)&255, i&255))
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := f.Validate("ip"); err != nil {
			b.Fatal(err)
		}
	}
}

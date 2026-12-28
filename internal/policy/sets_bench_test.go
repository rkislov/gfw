package policy

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkLargeNFTSet(b *testing.B) {
	g := AddressGroup{ID: "test", Family: "ipv4"}
	for i := range 100000 {
		g.Networks = append(g.Networks, fmt.Sprintf("10.%d.%d.%d/32", i>>16, (i>>8)&255, i&255))
	}
	c := Config{AddressGroups: []AddressGroup{g}}
	b.ReportAllocs()
	for b.Loop() {
		var out strings.Builder
		emitSets(&out, c)
	}
}

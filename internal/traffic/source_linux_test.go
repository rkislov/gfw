//go:build linux

package traffic

import "testing"

func TestLogBindBatching(t *testing.T) {
	for _, ct := range []bool{false, true} {
		b := logBindRequest(ct)
		a := attributes(b[20:])
		if u16(b[18:20]) != Group || u32(a[3]) != 16384 || u32(a[4]) != 5 || u32(a[5]) != 32 || u16(a[6])&1 == 0 || (u16(a[6])&4 != 0) != ct {
			t.Fatalf("invalid NFLOG config: %v", a)
		}
	}
}

package l7

import "testing"

func TestAuditVerdictsUseExplicitIDs(t *testing.T) {
	ids := []uint32{0xfffffffe, 1, 7}
	buf := make([]byte, 8192)
	for _, pass := range []bool{true, false} {
		b := auditVerdicts(buf, ids, pass)
		if len(b) != 32*len(ids) {
			t.Fatal(len(b))
		}
		for _, id := range ids {
			a := attributes(b[20:32])[2]
			if native.Uint32(b) != 32 || native.Uint32(b[8:]) != id || native.Uint16(b[4:]) != verdictMsg || network.Uint16(b[18:]) != AuditQueue || len(a) != 8 || network.Uint32(a[4:]) != id || (network.Uint32(a) == 1) != pass {
				t.Fatalf("invalid verdict for %d", id)
			}
			b = b[32:]
		}
	}
}

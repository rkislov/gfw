package l7

import (
	"testing"
)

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

func TestAuditQueueDepth(t *testing.T) {
	for input, want := range map[string]uint32{"": 4096, "0": 4096, "-1": 4096, "1024": 4096, "65536": 65536, "131072": 131072, "131073": 4096} {
		t.Setenv("GFW_AUDIT_QUEUE_DEPTH", input)
		if auditQueueDepth() != want {
			t.Fatal(input)
		}
	}
}

func TestDownstreamBackpressure(t *testing.T) {
	if inspectionBusy("43150 1 80000 2 65531 0 0 1 1\n44051 2 2047 2 65531 0 0 2 1") {
		t.Fatal("self throttling")
	}
	for _, q := range []string{"44016", "44051", "43013", "43104", "43200"} {
		if !inspectionBusy(q + " 1 2048 2 65531 0 0 2 1") {
			t.Fatal(q)
		}
	}
}

func TestAuditLaneIDs(t *testing.T) {
	for _, raw := range []string{"", "1", "0,1", "1,1", "4,,6", "4,5,6,7,8", "2,-1", "3,1024"} {
		if _, err := AuditCPUs(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	cpus, err := AuditCPUs("4,5,6,7")
	if err != nil || len(cpus) != 4 {
		t.Fatal(cpus, err)
	}
	for i := range cpus {
		q := uint16(AuditQueue + i)
		b := queueVerdicts(q, make([]byte, 64), []uint32{41, 43}, true)
		for j, id := range []uint32{41, 43} {
			v := b[j*32:]
			if network.Uint16(v[18:]) != q || network.Uint32(v[28:]) != id {
				t.Fatal("cross-lane verdict", i, id)
			}
		}
	}
}

func TestQueueCPUExpansion(t *testing.T) {
	cpus, err := AuditQueueCPUs("4,5,6,7", "2")
	if err != nil || len(cpus) != 8 {
		t.Fatal(cpus, err)
	}
	for i, cpu := range cpus {
		if cpu != 4+i%4 {
			t.Fatal(cpus)
		}
		buf := queueVerdicts(uint16(AuditQueue+i), make([]byte, 32), []uint32{1}, false)
		if network.Uint16(buf[18:]) != uint16(AuditQueue+i) || network.Uint32(buf[24:]) != 0 {
			t.Fatal("incorrect drop verdict", i)
		}
	}
	for _, raw := range []string{"0", "-1", "3", "1,2"} {
		if _, err := AuditQueueCPUs("4,5,6,7", raw); err == nil {
			t.Fatal("invalid number of readers", raw)
		}
	}
}

func TestClassifierMixedVerdicts(t *testing.T) {
	var storage [3 * 40]byte
	for i := range storage {
		storage[i] = 0xff
	}
	var data = storage[:0]
	ids := []uint32{0xffffffff, 0, 9}
	for i, id := range ids {
		data = appendVerdict(data, Queue, id, i != 1, []uint32{0xabcd, 0xdead, 0}[i])
	}
	for i, id := range ids {
		size := int(native.Uint32(data))
		if size != []int{40, 32, 32}[i] || native.Uint32(data[8:]) != id || network.Uint16(data[18:]) != Queue {
			t.Fatal("header", i)
		}
		attrs := attributes(data[20:size])
		if network.Uint32(attrs[2][4:]) != id || (network.Uint32(attrs[2]) != 0) != (i != 1) {
			t.Fatal("wrong verdict", i)
		}
		if i == 0 && network.Uint32(attrs[3]) != 0xabcd || i > 0 && len(attrs[3]) != 0 {
			t.Fatal("wrong mark", i)
		}
		data = data[size:]
	}
	if len(data) != 0 {
		t.Fatal("unexpected extra messages")
	}
}

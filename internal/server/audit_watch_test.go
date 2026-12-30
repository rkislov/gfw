package server

import (
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestSampleState(t *testing.T) {
	st := traffic.Status{}
	check := traffic.AuditCheck{Rows: 10, Original: 7, Reply: 3, Matched: true, DirectionsChecked: true, DirectionsMatch: true}
	p := traffic.PathReport{Packets: 10, Rules: 10, KernelPairs: 10, OriginalPairs: 7, ReplyPairs: 3}
	want := func(w string) {
		t.Helper()
		if got := sampleState(st, check, p); got != w {
			t.Fatalf("got %s, want %s", got, w)
		}
	}
	want("paired")
	check.QueueIDs, check.QueueOffsets = 10, 1
	want("paired")
	check.QueueIDs--
	want("uncertain")
	check.QueueIDs++
	check.QueueOffsets++
	want("mismatch")
	check.QueueOffsets--
	st.Audit.QueueBreaks++
	want("errors")
	st.Audit.QueueBreaks--
	p.OriginalPairs, p.ReplyPairs = 6, 4
	want("mismatch")
	p.OriginalPairs, p.ReplyPairs = 7, 3
	p.InvalidRules++
	want("mismatch")
	p.InvalidRules--
	p.SharedTrace = 1
	want("linux_paired")
	p.KernelPairs--
	want("uncertain")
	p.KernelPairs++
	p.SharedTrace = 0
	p.FlowConflicts = 1
	want("mismatch")
	p.FlowConflicts = 0
	check.DirectionsMatch = false
	want("mismatch")
	check.DirectionsMatch = true
	st.Evicted = 1
	want("errors")
	st.Evicted = 0
	st.NFLOGLoss = 1
	want("errors")
}

func TestAuditEvictionBaseline(t *testing.T) {
	var watch auditWatch
	s := traffic.Status{Run: "one", Evicted: 3570913, AuditWindow: traffic.AuditWindow{First: 1}}
	check := func(want uint64) {
		t.Helper()
		_, delta := watch.observe(s)
		if delta != want {
			t.Fatalf("evictions %d, want %d", delta, want)
		}
	}
	check(0)
	s.Evicted += 3
	check(3)
	s.AuditWindow.First = 131073
	check(3)
	s.Run = "two"
	check(0)
	s.Evicted = 0
	check(0)
	s.Evicted++
	check(1)
}

func TestIntegritySamples(t *testing.T) {
	var m trafficManager
	s := auditSample{Run: "one", State: "paired", Check: &traffic.AuditCheck{Missing: 2}, Path: &traffic.PathReport{OriginalPairs: 4, ReplyPairs: 3, VPPConflicts: 1}}
	if sampleState(traffic.Status{}, traffic.AuditCheck{Rows: 1, Original: 1, Matched: true, DirectionsChecked: true, DirectionsMatch: true}, traffic.PathReport{Packets: 1, Rules: 1, KernelPairs: 1, OriginalPairs: 1, VPPConflicts: 1}) != "mismatch" {
		t.Fatal("VPP conflict hidden")
	}
	for i := int64(1); i <= 62; i++ {
		s.At = i
		m.recordSample(s)
	}
	if len(m.integrity) != 60 || m.integrity[0].At != 3 || m.integrity[0].Conflicts != 1 || m.integrity[0].Reply != 3 || m.integrity[0].Missing != 2 {
		t.Fatal(m.integrity)
	}
	s.At++
	s.State = "pending"
	m.recordSample(s)
	if m.integrity[59].Complete {
		t.Fatal("pending sample rendered as complete")
	}
	s.Run = "new"
	s.At++
	m.recordSample(s)
	if len(m.integrity) != 1 {
		t.Fatal("cross-run sample")
	}
}

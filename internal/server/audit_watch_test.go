package server

import (
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestSampleState(t *testing.T) {
	st := traffic.Status{}
	check := traffic.AuditCheck{Rows: 10, Matched: true, DirectionsChecked: true, DirectionsMatch: true}
	p := traffic.PathReport{Packets: 10, Rules: 10, KernelPairs: 10}
	want := func(w string) {
		t.Helper()
		if got := sampleState(st, check, p); got != w {
			t.Fatalf("got %s, want %s", got, w)
		}
	}
	want("paired")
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

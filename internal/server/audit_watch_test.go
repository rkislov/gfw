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
	st.NFLOGLoss = 1
	want("errors")
}

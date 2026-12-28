package tuning

import "testing"

func TestWorkerBudget(t *testing.T) {
	a := CPUAllocation{Workers: []int{1, 2, 3}, Active: true}
	if a.WorkerBudget(3) != 3 || a.WorkerBudget(2) != 2 || a.WorkerBudget(12) != 3 {
		t.Fatal("pinned")
	}
	a.Active = false
	if a.WorkerBudget(1) != 1 || a.WorkerBudget(4) != 3 {
		t.Fatal("unreserved")
	}
}

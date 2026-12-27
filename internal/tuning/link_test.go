package tuning

import "testing"

func TestSpeedBudgets(t *testing.T) {
	base := recommendation(16384, 2)
	a, b, c := linkTargets(base, "1g", 16384), linkTargets(base, "10g", 16384), linkTargets(base, "25g", 16384)
	if a[1] >= b[1] || b[1] >= c[1] || b[3] >= c[3] || c[2] != base[2] || base[1] != 2048 || linkTargets(recommendation(1024, 1), "25g", 1024)[1] > 2048 {
		t.Fatal(base, a, b, c)
	}
}

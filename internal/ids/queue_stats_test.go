package ids

import (
	"strings"
	"testing"
)

func TestQueueStatsOwnership(t *testing.T) {
	plan := QueuePlan{44000, 2}
	a := " 44001\t301 5 2 65531 9 2 1 1\n"
	b := "44000 302 7 2 65531 4 3 2 1"
	for _, invalid := range []string{"44000 0 7 2 65531 4 3 2", "44000 302 7 2 65531 bad 3 2", "44000 302 -1 2 65531 4 3 2", a} {
		if _, _, err := parseQueueGroup(a+invalid, plan); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	q, peers, err := parseQueueGroup(a+"44002 0 -99 2 65531 3 8 2\n"+b, plan)
	if err != nil || q == nil || q.Waiting != 12 || q.PortID != 302 || q.UserDropped != 5 || q.KernelDropped != 13 ||
		len(peers) != 2 || peers[0] != 302 || peers[1] != 301 {
		t.Fatal(q, peers, err)
	}
}

func BenchmarkQueueStats(b *testing.B) {
	raw := strings.Repeat("43150 1 2048 2 65531 0 0 1 1\n", 18) + "44001 301 5 2 65531 9 2 1 1\n44000 302 7 2 65531 4 3 2 1\n"
	for b.Loop() {
		if q, _, err := parseQueueGroup(raw, QueuePlan{44000, 2}); err != nil || q == nil {
			b.Fatal(err)
		}
	}
}

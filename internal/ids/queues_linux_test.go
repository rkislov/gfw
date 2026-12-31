package ids

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
)

func TestIPSWorkerQueues(t *testing.T) {
	for _, v := range []string{"", "0", "5", "-1", "bad"} {
		t.Setenv("GFW_IPS_WORKERS", v)
		if IPSQueues(43104).String() != "43104" {
			t.Fatal(v)
		}
	}
	t.Setenv("GFW_IPS_WORKERS", "4")
	seen := map[int]bool{}
	for _, p := range append(inspection.All(), inspection.Profile{}) {
		if p.ID() == 1 {
			continue
		}
		r := &Runtime{profile: p, path: "/usr/bin/suricata"}
		plan := IPSQueues(r.queueNumber())
		if plan.Count != 4 {
			t.Fatal(plan)
		}
		args := strings.Join(r.command(t.Context(), "/tmp", Config{Enabled: true, Mode: "ips"}, true).Args, " ")
		for i := range plan.Count {
			num := plan.First + i
			if seen[num] || !strings.Contains(args, "-q "+(QueuePlan{num, 1}).String()) {
				t.Fatal(num, args)
			}
			seen[num] = true
		}
	}
}

func TestIPSQueueGroupStats(t *testing.T) {
	plan := QueuePlan{44000, 2}
	a := "44001 301 5 2 65531 9 2 1 1\n"
	b := "44000 302 7 2 65531 4 3 2 1\n"
	if q, peers, err := parseQueueGroup(a, plan); err != nil || q != nil || len(peers) == 0 {
		t.Fatal(q, peers, err)
	}
	q, peers, err := parseQueueGroup(a+b, plan)
	if err != nil || q == nil || q.Waiting != 12 || q.UserDropped != 5 || q.KernelDropped != 13 || q.PortID != 302 || peers[1] != 301 {
		t.Fatal(q, peers, err)
	}
	if _, _, err := parseQueueGroup(a+a, plan); err == nil {
		t.Fatal("duplicate ownership")
	}
}

func TestVerifiedQueueSnapshot(t *testing.T) {
	t.Setenv("GFW_IPS_WORKERS", "2")
	c := Config{Enabled: true, Mode: "ips"}
	s := &sensor{config: c, done: make(chan struct{}), queuePeers: []uint64{302, 301}}
	r := &Runtime{current: s}
	snapshot := queueSnapshot{loaded: true, raw: "44001 301 5 2 65531 9 2 1 1\n44000 302 7 2 65531 4 3 2 1\n"}
	if q, err := r.verifyQueue(c, &snapshot); err != nil || q == nil || q.Waiting != 12 {
		t.Fatal("verified status", q, err)
	}
	s.queuePeers[0]++
	if q, err := r.verifyQueue(c, &snapshot); err == nil || q != nil {
		t.Fatal("exposed stats of another owner", q, err)
	}
	s.queuePeers[0]--
	close(s.done)
	if q, err := r.verifyQueue(c, &snapshot); err == nil || q != nil {
		t.Fatal("stale process", q, err)
	}
}

func TestIPSProcessSlots(t *testing.T) {
	workers := map[inspection.Profile]*Runtime{}
	r := &Runtime{workers: workers}
	a, b := inspection.All()[1], inspection.All()[2]
	workers[a] = &Runtime{cpuSlot: r.nextSlot()}
	workers[b] = &Runtime{cpuSlot: r.nextSlot()}
	delete(workers, a)
	if workers[b].cpuSlot != 2 || r.nextSlot() != 1 {
		t.Fatal("unstable assignment")
	}
	t.Setenv("GFW_IPS_CPUS", "invalid")
	if cpus, err := r.workerCPUs(Config{Enabled: true, Mode: "ids"}); err != nil || len(cpus) != 0 {
		t.Fatal("passive IDS affected")
	}
	if err := r.Activate(Config{Enabled: true, Mode: "ips", Interfaces: []string{"eth0"}, HomeNet: []string{"10.0.0.0/8"}, FailurePolicy: "closed", Rules: `alert tcp any any -> any any (msg:"test"; sid:1000111; rev:1;)`}); err == nil || !strings.Contains(err.Error(), "GFW_IPS_CPUS") {
		t.Fatal("validate affinity before stopping sensors", err)
	}
}

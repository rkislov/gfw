package l7

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

func TestSharedInspectionBudget(t *testing.T) {
	now := time.Now()
	var g inspectionGate
	reads := 0
	line := "44000 1 0 2 65531 0 0 1 1"
	read := func() (string, error) { reads++; return line, nil }
	for range 4 {
		if g.sample(now, 0, 128, read) {
			t.Fatal("empty queue")
		}
	}
	if reads != 1 {
		t.Fatal(reads)
	}
	line = "44000 1 2048 2 65531 0 0 1 1"
	if !g.sample(now, 0, 1, read) || reads != 2 {
		t.Fatal("stale capacity")
	}
	line = ""
	if !g.sample(now, 0, 1, read) || reads != 2 {
		t.Fatal("busy sample not shared")
	}
	if g.sample(now.Add(250*time.Microsecond), 0, 1, read) || reads != 3 {
		t.Fatal("stale pressure")
	}
}

func TestAuditGatherAfterWAL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		b := auditBuffers(4096)[0]
		previous := make(chan error)
		empty := make(chan struct{}, 1)
		packets := []uint32{0xffffffff}
		go func() {
			<-empty
			time.Sleep(4 * time.Millisecond)
			packets = append(packets, 0, 1, 2, 3, 4)
			previous <- nil
		}()
		drain := func(job *auditBurst, until time.Time) error {
			for len(packets) > 0 && job.canRead(ctx, until) {
				id := packets[0]
				packets = packets[1:]
				job.put(job.n, id, traffic.Event{At: int64(id)}, nil)
				job.n++
				if !until.IsZero() {
					time.Sleep(100 * time.Microsecond)
				}
			}
			if until.IsZero() {
				empty <- struct{}{}
			}
			return nil
		}
		if err := b.gather(ctx, previous, drain); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(b.ids[:b.n], []uint32{0xffffffff, 0, 1, 2}) {
			t.Fatal("late burst was lost, reordered or ran past its time slice", b.ids[:b.n])
		}
		for i, id := range b.ids[:b.n] {
			if b.events[i].At != int64(id) {
				t.Fatal("mismatched packet and verdict", i)
			}
		}
		start := time.Now()
		if err := b.gather(ctx, nil, drain); err != nil || time.Since(start) != 0 || !slices.Equal(b.ids[:b.n], []uint32{3, 4}) {
			t.Fatal("idle waiting or lost suffix", err, b.ids[:b.n])
		}
	})
}

func TestAuditGatherBoundaries(t *testing.T) {
	failure := errors.New("verdict failed")
	for _, test := range []struct {
		name                     string
		depth, first             int
		previousErr, errorOnRead error
		cancel                   bool
		wantN, wantCalls         int
	}{
		{"empty", 4, 0, nil, nil, false, 0, 1},
		{"full", 4, 4, nil, nil, false, 4, 1},
		{"partial", 4, 2, nil, nil, false, 4, 2},
		{"cancelled", 4, 2, nil, nil, true, 2, 1},
		{"writer failed", 4, 2, failure, nil, false, 2, 1},
		{"reader failed", 4, 2, nil, failure, false, 2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.cancel {
				cancel()
			}
			b := auditBuffers(uint32(4 * test.depth))[0]
			calls := 0
			done := make(chan error, 1)
			done <- test.previousErr
			err := b.gather(ctx, done, func(job *auditBurst, until time.Time) error {
				calls++
				for job.canRead(ctx, until) && (calls > 1 || job.n < test.first) {
					job.put(job.n, uint32(job.n), traffic.Event{}, nil)
					job.n++
				}
				return test.errorOnRead
			})
			if errors.Is(err, failure) != (test.previousErr != nil || test.errorOnRead != nil) || b.n != test.wantN || calls != test.wantCalls || (len(done) == 1) != (test.first == 0) {
				t.Fatal("incorrect completion fence", err, b.n, calls, len(done))
			}
		})
	}
}

func TestInspectionWorkerIsolation(t *testing.T) {
	var plan atomic.Bool
	plan.Store(true)
	var raw strings.Builder
	for i, n := range []int{2100, 0, 320, 0, 0, 0, 2050, 0} {
		fmt.Fprintf(&raw, "%d 111 %d 2 65531 0 0 11 1\n", 44016+i, n)
	}
	snapshot := raw.String()
	reads := 0
	read := func() (string, error) { reads++; return snapshot, nil }
	g := inspectionGate{width: 4, split: &plan}
	now := time.Now()
	for _, i := range []int{0, 1, 2, 3, 1, 3} {
		if got := g.sample(now, i, 128, read); got != (i == 0 || i == 2) {
			t.Fatalf("wrong pressure on lane %d", i)
		}
	}
	if reads != 1 || g.grants != 0 {
		t.Fatal("split lanes multiplied snapshot budget", reads, g.grants)
	}
	if g.sample(now, 1, 128, read) || reads != 2 {
		t.Fatal("grants did not trigger refresh")
	}
	plan.Store(false)
	if !g.sample(now, 1, 128, read) || reads != 2 {
		t.Fatal("live plan invalidation missed")
	}
	plan.Store(true)
	for _, extra := range []string{"43200 5 2048 2 65531 0 0 1 1", "43104 5 2048 2 65531 0 0 1 1", "43200 5 980 2 65531 0 0 1 1", "44048 5 1 2 65531 0 0 1 1"} {
		if inspectionPressure(snapshot+extra, 4) != allLanes {
			t.Fatal("missing common pressure", extra)
		}
	}
	for _, n := range []int{0, 1, 2, 3, 5, 8} {
		if inspectionPressure(snapshot, n) != allLanes {
			t.Fatal("width mismatch", n)
		}
	}
	snapshot = ""
	if g.sample(now.Add(inspectionInterval), 0, 1, read) {
		t.Fatal("worker not released")
	}
}

func TestInspectionBusyConcurrent(t *testing.T) {
	var plan atomic.Bool
	plan.Store(true)
	g := inspectionGate{width: 2, split: &plan}
	raw := "44048 1 10 2 65531 0 0 1 1\n44049 1 2048 2 65531 0 0 1 1\n"
	now := time.Now()
	read := func() (string, error) { return raw, nil }
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 64 {
				if g.sample(now, i%2, 128, read) != (i%2 == 1) {
					t.Error("wrong worker throttled")
				}
			}
		})
	}
	wg.Wait()
}

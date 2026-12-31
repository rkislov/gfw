package l7

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	inspectionLimit    = 2048
	inspectionInterval = 250 * time.Microsecond
	inspectionBudget   = 512
	allLanes           = 0xff
)

// One proc snapshot covers every audit lane. A bit represents the worker
// at the same symhash offset in ANY profile, never a policy verdict.
func inspectionPressure(data string, width int) uint8 {
	var busy uint8
	var present [13]uint8
	var dpi, peak int
	for line := range strings.Lines(data) {
		var id, depth, col int
		var err error
		for field := range strings.FieldsSeq(line) {
			col++
			if col == 1 {
				id, err = strconv.Atoi(field)
				if err != nil || id != Queue && id != 43013 && (id < 43102 || id > 43112) && (id < 44000 || id > 44051) {
					break
				}
			}
			if col == 3 {
				depth, err = strconv.Atoi(field)
				if err != nil || depth < 0 {
					break
				}
			}
			if col == 8 {
				break
			}
		}
		if col != 8 {
			continue
		}
		if id == Queue {
			dpi = depth
		}
		if id < 44000 || width < 2 || width > 4 {
			if depth >= inspectionLimit {
				return allLanes
			}
			continue
		}
		slot, worker := (id-44000)/4, (id-44000)%4
		mask := uint8(1 << worker)
		if worker >= width || present[slot]&mask != 0 {
			width = 0
		}
		present[slot] |= mask
		peak = max(peak, depth)
		if depth >= inspectionLimit {
			busy |= mask
		}
	}
	if busy == 0 {
		return 0
	}
	// The shared nDPI queue is upstream of IPS. Leave room for in-flight
	// verdicts, including a complete snapshot of grants, on a busy worker.
	if width < 2 || width > 4 || dpi+peak >= 4096-2*inspectionBudget {
		return allLanes
	}
	for _, mask := range present {
		if mask != 0 && mask != uint8(1<<width)-1 {
			return allLanes
		}
	}
	return busy
}

func inspectionBusy(data string) bool { return inspectionPressure(data, 0) != 0 }

// All lanes together can consume at most 512 grants per snapshot. Only
// a verified live, equal-width symhash plan can localize IPS pressure.
type inspectionGate struct {
	mu       sync.Mutex
	snapshot bytes.Buffer
	until    time.Time
	grants   int
	busy     uint8
	width    int
	split    *atomic.Bool
}

func (g *inspectionGate) sample(now time.Time, lane, n int, read func() (string, error)) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	split := g.split != nil && g.split.Load() && lane >= 0 && lane < g.width
	mask := uint8(allLanes)
	if split {
		mask = 1 << lane
	}
	if !now.Before(g.until) || (g.busy&mask == 0 && g.grants < n) {
		raw, err := read()
		g.busy = 0
		g.grants = inspectionBudget
		g.until = now.Add(inspectionInterval)
		if err != nil {
			g.until = now
		} else {
			g.busy = inspectionPressure(raw, g.width)
		}
	}
	if g.busy&mask != 0 {
		return true
	}
	g.grants -= n
	return false
}

// procfs reports a file size of zero. Reusing the buffer avoids repeated
// grow-and-copy allocations as more IPS queues appear. Each fresh open sees
// the current namespace and must be read through EOF, including short reads.
func (g *inspectionGate) readQueues() (string, error) {
	file, err := os.Open("/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		return "", err
	}
	defer file.Close()
	g.snapshot.Reset()
	if _, err := g.snapshot.ReadFrom(file); err != nil {
		return "", err
	}
	return g.snapshot.String(), nil
}

func (g *inspectionGate) wait(ctx context.Context, lane, n int) {
	// Don't release a whole burst solely because the worker stayed busy for
	// 250 ms. Cancellation still lets the current durable burst finish.
	for ctx.Err() == nil && g.sample(time.Now(), lane, n, g.readQueues) {
		time.Sleep(inspectionInterval)
	}
}

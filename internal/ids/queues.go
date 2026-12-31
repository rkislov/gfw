package ids

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// QueuePlan is shared by nftables and Suricata. One process per profile,
// one NFQUEUE per worker. The kernel range hash keeps flow affinity.
// Keep legacy numbers for existing installations and rollback snapshots.
type QueuePlan struct{ First, Count int }

func IPSQueues(legacy int) QueuePlan {
	n, err := strconv.Atoi(os.Getenv("GFW_IPS_WORKERS"))
	if err != nil || n < 2 || n > 4 {
		return QueuePlan{legacy, 1}
	}
	slot := 0
	if legacy != QueueNumber {
		slot = legacy - 43100
		if slot < 1 || slot > 12 {
			return QueuePlan{legacy, 1}
		}
	}
	return QueuePlan{44000 + slot*4, n}
}

func (p QueuePlan) String() string {
	s := strconv.Itoa(p.First)
	if p.Count > 1 {
		s += "-" + strconv.Itoa(p.First+p.Count-1)
	}
	return s
}

// Statement keeps both directions together while distributing sessions
// between the same two addresses. The dynamic expression has no bypass
// flag, so explicit fail-open policies use the kernel queue range.
func (p QueuePlan) Statement(open bool) string {
	if !open && p.Count > 1 {
		return "queue to symhash mod " + strconv.Itoa(p.Count) + " offset " + strconv.Itoa(p.First)
	}
	q := "queue num " + p.String()
	if open {
		q += " bypass"
	}
	return q
}

func parseQueueGroup(raw string, plan QueuePlan) (*QueueStatus, []uint64, error) {
	var sum QueueStatus
	peers := make([]uint64, plan.Count)
	found := 0
nextQueue:
	for line := range strings.Lines(raw) {
		var fields [8]string
		count, i := 0, 0
		for value := range strings.FieldsSeq(line) {
			if count == 0 {
				num, err := strconv.Atoi(value)
				i = num - plan.First
				if err != nil || i < 0 || i >= plan.Count {
					continue nextQueue
				}
			}
			fields[count] = value
			count++
			if count == len(fields) {
				break
			}
		}
		if count < len(fields) {
			continue
		}
		owner, err1 := strconv.ParseUint(fields[1], 10, 64)
		waiting, err2 := strconv.ParseUint(fields[2], 10, 64)
		kernel, err3 := strconv.ParseUint(fields[5], 10, 64)
		user, err4 := strconv.ParseUint(fields[6], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return nil, nil, errors.New("Не удалось прочитать состояние NFQUEUE")
		}
		if owner == 0 || peers[i] != 0 {
			return nil, nil, errors.New("invalid NFQUEUE owner")
		}
		peers[i] = owner
		sum.Waiting += waiting
		sum.UserDropped += user
		sum.KernelDropped += kernel
		found++
	}
	if found == 0 {
		return nil, nil, nil
	}
	if found != plan.Count {
		return nil, peers, nil
	}
	sum.PortID = peers[0]
	return &sum, peers, nil
}

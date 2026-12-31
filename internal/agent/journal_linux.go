package agent

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

// StartAuditJournal binds all receivers before publishing readiness. The
// collector owns the directory lock for the lifetime of every child WAL.
// Stop the VPP receiver and HTTP export first, then the returned receivers.
// Collector.Close drains the parent and closes the WALs under the same lock.
func StartAuditJournal(c *traffic.Collector, annotate func(*traffic.Event)) (*traffic.PacketLanes, func(), error) {
	return startJournal(c, annotate, 0, nil)
}

func startJournal(c *traffic.Collector, annotate func(*traffic.Event), live int, target *int) (*traffic.PacketLanes, func(), error) {
	raw, perCPU := os.Getenv("GFW_AUDIT_CPUS"), os.Getenv("GFW_AUDIT_QUEUES_PER_CPU")
	var cpus []int
	if raw != "" {
		var err error
		cpus, err = l7.AuditQueueCPUs(raw, perCPU)
		if err != nil {
			return nil, nil, err
		}
	} else if perCPU != "" && perCPU != "1" {
		return nil, nil, errors.New("GFW_AUDIT_QUEUES_PER_CPU requires GFW_AUDIT_CPUS")
	}
	if target != nil {
		*target = max(1, len(cpus))
	}
	// Keep old queue sockets until the smaller policy is applied and
	// confirmed. Never strand active flows while reducing the worker set.
	if live > max(1, len(cpus)) {
		if len(cpus) == 0 {
			var mask unix.CPUSet
			if err := unix.SchedGetaffinity(0, &mask); err != nil {
				return nil, nil, err
			}
			for id := 1; id < 1024 && len(cpus) < live; id++ {
				if mask.IsSet(id) {
					cpus = append(cpus, id)
				}
			}
			if len(cpus) == 0 {
				return nil, nil, errors.New("no available audit CPU outside CPU 0")
			}
		}
		base := len(cpus)
		for len(cpus) < live {
			cpus = append(cpus, cpus[len(cpus)%base])
		}
	}
	if len(cpus) == 0 {
		if err := c.CheckSingleWAL(); err != nil {
			return nil, nil, err
		}
		stop, err := l7.StartAnnotatedAudit(c, annotate)
		return nil, stop, err
	}
	lanes, err := c.OpenPacketLanes(len(cpus))
	if err != nil {
		return nil, nil, err
	}
	var split *atomic.Bool
	stopWatch := func() {}
	if os.Getenv("GFW_AUDIT_BACKPRESSURE") == "1" && len(cpus) <= 4 {
		split, stopWatch = watchInspectionLayout(len(cpus))
	}
	stop, err := l7.StartAuditLanes(c, lanes, cpus, annotate, split)
	if err != nil {
		stopWatch()
		return nil, nil, errors.Join(err, lanes.Close())
	}
	return lanes, func() { stop(); stopWatch() }, nil
}

func (m *Manager) startServiceAudit() error {
	raw, err := m.backend.(NFT).run("", "-s", "list", "chain", "inet", "gfw", "packet_audit")
	if err != nil && !strings.Contains(err.Error(), "No such file or directory") {
		return err
	}
	_, stop, err := startJournal(m.traffic, nil, liveAuditWidth(string(raw)), &m.auditTarget)
	if err == nil {
		m.stopAudit = stop
	}
	return err
}

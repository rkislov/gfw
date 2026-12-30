package l7

import (
	"container/list"
	"errors"
	"hash/maphash"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/tuning"
	"golang.org/x/sys/unix"
)

const budget = 12

// Recycle ordinary Ethernet payloads across the reader and classifier shards.
// Jumbo frames are never retained in the pool.
var packets = sync.Pool{New: func() any { return new([2048]byte) }}

func (f *frame) retain() {
	if len(f.packet) > 2048 {
		f.packet = append([]byte(nil), f.packet...)
		return
	}
	f.buf = packets.Get().(*[2048]byte)
	f.packet = f.buf[:copy(f.buf[:], f.packet)]
}
func (f *frame) release() {
	if f.buf != nil {
		packets.Put(f.buf)
	}
}

type flowKey struct {
	label uint64
	flow  string
}
type entry struct {
	probe   hostProbe
	key     flowKey
	id      uint64
	last    time.Time
	samples int
	done    bool
	result  decision
}
type rules map[uint64]*dispatch
type Engine struct {
	fd                                                          int
	collector                                                   *traffic.Collector
	table                                                       atomic.Pointer[rules]
	closed, dead                                                atomic.Bool
	wg                                                          sync.WaitGroup
	stop                                                        chan struct{}
	workers                                                     []*shard
	packets, hits, denied, limited, faults, unknown, classified atomic.Uint64
	backpressure, timeouts                                      atomic.Uint64
}
type shard struct {
	mark     uint32
	buffered int
	*Engine
	input  chan frame
	worker *worker
	retry  time.Time
	next   uint64
	recent list.List
	cache  map[flowKey]*list.Element
}

func Probe() error {
	w, e := start()
	if e == nil {
		w.close()
	}
	return e
}
func Open(c *traffic.Collector) (*Engine, error) {
	fd, err := listen()
	if err != nil {
		return nil, err
	}
	e := &Engine{fd: fd, collector: c, stop: make(chan struct{})}
	// Respect a smaller cpuset after the panel reservation. Do not
	// subtract the panel twice if the process is already pinned.
	cpus := tuning.CurrentCPUs()
	workers := cpus.WorkerBudget(runtime.GOMAXPROCS(0))
	for range max(1, min(8, workers)) {
		w, err := start()
		if err != nil {
			e.Close()
			return nil, err
		}
		s := &shard{Engine: e, input: make(chan frame, 512), worker: w, cache: map[flowKey]*list.Element{}}
		e.workers = append(e.workers, s)
		e.wg.Go(s.run)
	}
	e.wg.Go(e.read)
	return e, nil
}
func (e *Engine) Sync(set map[uint64]Binding) {
	next := rules{}
	for label, b := range set {
		d := prepare(b)
		if old := e.table.Load(); old != nil && (*old)[label] != nil {
			d.limits = (*old)[label].limits
		}
		next[label] = d
	}
	e.table.Store(&next)
}
func (e *Engine) Close() {
	if e == nil || e.closed.Swap(true) {
		return
	}
	close(e.stop)
	e.wg.Wait()
	unix.Close(e.fd)
}
func (e *Engine) Status() *Status {
	if e == nil {
		return nil
	}
	return &Status{Running: !e.dead.Load() && !e.closed.Load(), Workers: len(e.workers), Backpressure: e.backpressure.Load(), Timeouts: e.timeouts.Load(), Packets: e.packets.Load(), Hits: e.hits.Load(), Denied: e.denied.Load(), Limited: e.limited.Load(), Errors: e.faults.Load(), Unknown: e.unknown.Load(), Classified: e.classified.Load()}
}
func (e *Engine) answer(id uint32, pass bool, mark ...uint32) {
	if !pass {
		e.denied.Add(1)
	}
	if err := verdict(e.fd, id, pass, mark...); err != nil {
		e.faults.Add(1)
	}
}
func (e *Engine) read() {
	defer e.dead.Store(true)
	buf := make([]byte, 128<<10)
	seed := maphash.MakeSeed()
	poll := []unix.PollFd{{Fd: int32(e.fd), Events: unix.POLLIN}}
	for !e.closed.Load() {
		ready, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) || ready == 0 {
			continue
		}
		if err != nil {
			return
		}
		n, from, err := unix.Recvfrom(e.fd, buf, unix.MSG_DONTWAIT)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			e.faults.Add(1)
			if err == unix.ENOBUFS {
				continue
			}
			return
		}
		if from.(*unix.SockaddrNetlink).Pid != 0 {
			continue
		}
		e.packets.Add(1)
		f, ok := decode(e.collector, buf[:n])
		if !ok {
			e.faults.Add(1)
			e.answer(f.id, false)
			continue
		}
		s := e.workers[maphash.String(seed, f.event.FlowID)%uint64(len(e.workers))]
		// Own the packet until this shard returns its verdict.
		f.retain()
		select {
		case s.input <- f:
		default:
			if e.collector.AuditReady() {
				// Retain order on a temporarily busy shard. Bound the wait
				// to avoid stalling the entire kernel queue indefinitely.
				e.backpressure.Add(1)
				select {
				case s.input <- f:
					continue
				case <-e.stop:
					f.release()
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
			f.release()
			e.faults.Add(1)
			e.answer(f.id, false)
		}
	}
}
func (s *shard) run() {
	defer func() {
		if s.worker != nil {
			s.worker.close()
		}
	}()
	for !s.closed.Load() {
		select {
		case <-s.stop:
			return
		case f := <-s.input:
			table := s.table.Load()
			if table == nil || (*table)[f.label] == nil {
				f.release()
				s.faults.Add(1)
				s.answer(f.id, false)
				continue
			}
			ok := s.handle(f, (*table)[f.label], time.Now())
			f.release()
			s.answer(f.id, ok, s.mark)
		}
	}
}
func (s *shard) handle(f frame, d *dispatch, now time.Time) bool {
	s.mark = 0
	if !d.AuditTickets {
		f.event.Ticket = 0
	} else if f.event.Ticket >= traffic.TicketBase && f.event.Ticket < 0xa8000000 {
		// The zero-mark slot is available for application routing.
		f.marked = false
	}
	k := flowKey{f.label, f.event.FlowID}
	el := s.cache[k]
	if el != nil && now.Sub(el.Value.(*entry).last) > 2*time.Minute {
		s.clearProbe(el.Value.(*entry))
		s.recent.Remove(el)
		delete(s.cache, k)
		el = nil
	}
	if el == nil {
		if len(s.cache) >= 16384 {
			old := s.recent.Back()
			s.clearProbe(old.Value.(*entry))
			delete(s.cache, s.recent.Remove(old).(*entry).key)
		}
		s.next++
		el = s.recent.PushFront(&entry{key: k, id: s.next})
		s.cache[k] = el
	} else {
		s.recent.MoveToFront(el)
	}
	v := el.Value.(*entry)
	v.last = now
	if v.done {
		s.hits.Add(1)
	} else {
		c := Class{App: "Exempt"}
		if d.exempt(f.event.Source, f.event.Destination) {
			v.result = decision{action: "allow"}
		} else {
			if s.worker == nil {
				if now.Before(s.retry) {
					s.faults.Add(1)
					return false
				}
				s.retry = now.Add(5 * time.Second)
				var err error
				s.worker, err = start()
				if err != nil {
					s.faults.Add(1)
					return false
				}
			}
			var err error
			timeout := 500 * time.Millisecond
			if s.collector.AuditReady() {
				timeout = 2 * time.Second
			}
			c, err = s.worker.detectWithin(v.id, f.packet, now, timeout)
			if err != nil {
				s.faults.Add(1)
				if errors.Is(err, os.ErrDeadlineExceeded) {
					s.timeouts.Add(1)
				}
				s.worker.close()
				s.worker = nil
				s.retry = now.Add(time.Second)
				return false
			}
			v.samples++
			var host string
			var more bool
			if d.hosts {
				host, more = s.probeHost(v, f)
			}
			if v.samples < budget && (more || (host == "" && c.App == "Unknown")) {
				return true
			}
			s.clearProbe(v)
			v.result = d.decideHost(&c, host)
			if c.App == "Unknown" {
				s.unknown.Add(1)
			}
		}
		v.done = true
		s.classified.Add(1)
		a := f.event
		a.At = now.UnixMilli()
		a.Rule = d.ID
		a.Revision = d.Revision
		a.Action = v.result.action
		if s.collector != nil {
			if s.collector.AuditReady() {
				a.Trace = traffic.HeaderTrace(f.packet)
			}
			s.collector.LogApplication(a, c.Master, c.App, c.Category, v.result.name)
		}
	}
	if !f.marked {
		s.mark = v.result.packetMark()
	}
	switch v.result.action {
	case "drop":
		return false
	case "limit":
		if !v.result.bucket.take(len(f.packet), now) {
			s.limited.Add(1)
			return false
		}
	}
	return true
}

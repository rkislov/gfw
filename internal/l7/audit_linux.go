package l7

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
	"golang.org/x/sys/unix"
)

// The audit queue has its own socket and no dependency on libndpi. NF_ACCEPT
// here resumes at the next base chain, never after the policy or IPS hook.
const AuditQueue = 43150

func StartAudit(c *traffic.Collector) (func(), error) {
	return StartAnnotatedAudit(c, nil)
}

// StartAnnotatedAudit attaches a read-only policy prediction to observed
// packets before the durable commit. It never grants a firewall verdict.
// The callback may update the event but must not retain its pointer.
func StartAnnotatedAudit(c *traffic.Collector, annotate func(*traffic.Event)) (func(), error) {
	return startAuditQueue(c, c, annotate, AuditQueue, -1, new(inspectionGate))
}

func AuditCPUs(raw string) ([]int, error) {
	var cpus []int
	seen := map[int]bool{}
	for _, v := range strings.Split(raw, ",") {
		cpu, err := strconv.Atoi(v)
		if err != nil || cpu <= 0 || cpu >= 1024 || seen[cpu] {
			return nil, errors.New("invalid or duplicate audit CPU")
		}
		cpus = append(cpus, cpu)
		seen[cpu] = true
	}
	if len(cpus) < 2 || len(cpus) > 4 {
		return nil, errors.New("expected 2 to 4 audit CPUs")
	}
	return cpus, nil
}

// AuditQueueCPUs expands only complete cycles. Every CPU owns the same
// number of sockets, and each connection still hashes to a single FIFO.
func AuditQueueCPUs(raw, perCPU string) ([]int, error) {
	cpus, err := AuditCPUs(raw)
	if err != nil {
		return nil, err
	}
	switch perCPU {
	case "", "1":
		return cpus, nil
	case "2":
		return append(cpus, cpus...), nil
	default:
		return nil, errors.New("expected one or two audit queues per CPU")
	}
}

// StartAuditLanes binds every lane before callers activate the hook.
// The annotation function must support concurrent reads and must not
// retain the event pointer beyond the call.
func StartAuditLanes(parent *traffic.Collector, set *traffic.PacketLanes, cpus []int, annotate func(*traffic.Event), split *atomic.Bool) (func(), error) {
	if len(cpus) != len(set.Queues) || len(cpus) < 2 || len(cpus) > traffic.MaxPacketLanes {
		return nil, errors.New("invalid audit lanes")
	}
	gate := &inspectionGate{width: len(cpus), split: split}
	var stops []func()
	stop := func() {
		for _, f := range stops {
			f()
		}
	}
	for i, cpu := range cpus {
		if cpu <= 0 || cpu >= 1024 {
			stop()
			return nil, fmt.Errorf("invalid audit CPU %d", cpu)
		}
		f, err := startAuditQueue(parent, set.Queues[i], annotate, AuditQueue+uint16(i), cpu, gate)
		if err != nil {
			stop()
			return nil, err
		}
		stops = append(stops, f)
	}
	return stop, nil
}

func startAuditQueue(parent, c *traffic.Collector, annotate func(*traffic.Event), queue uint16, cpu int, gate *inspectionGate) (func(), error) {
	var pending [][]byte
	bind := func(ctx context.Context) (int, error) {
		ready, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := parent.WaitForNFLOG(ready); err != nil {
			return -1, errors.New("NFLOG не подтвердил готовность службы аудита")
		}
		if fd := c.TakeAuditFD(); fd >= 0 {
			return fd, nil
		}
		return openQueue(queue, &pending)
	}
	fd, err := bind(context.Background())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	started := make(chan error, 1)
	go func() {
		defer close(done)
		if cpu >= 0 {
			runtime.LockOSThread()
			var old, mask unix.CPUSet
			if e := unix.SchedGetaffinity(0, &old); e != nil || !old.IsSet(cpu) {
				runtime.UnlockOSThread()
				unix.Close(fd)
				started <- fmt.Errorf("unavailable audit CPU %d", cpu)
				return
			}
			mask.Set(cpu)
			if e := unix.SchedSetaffinity(0, &mask); e != nil {
				runtime.UnlockOSThread()
				unix.Close(fd)
				started <- e
				return
			}
			defer func() {
				if unix.SchedSetaffinity(0, &old) == nil {
					runtime.UnlockOSThread()
				}
			}()
		}
		c.SetAuditReady(true)
		started <- nil
		for {
			loopErr := auditLoop(ctx, fd, c, annotate, &pending, queue, gate)
			c.SetAuditReady(false)
			if loopErr == nil && ctx.Err() != nil && c.KeepAuditFD(fd) {
				return
			}
			unix.Close(fd)
			if ctx.Err() != nil {
				return
			}
			c.AuditError()
			for delay := 50 * time.Millisecond; ; delay = min(time.Second, delay*2) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				pending = nil
				next, e := bind(ctx)
				if e == nil {
					fd = next
					c.AuditRebound()
					c.SetAuditReady(true)
					break
				}
			}
		}
	}()
	if e := <-started; e != nil {
		cancel()
		<-done
		return nil, e
	}
	return func() { cancel(); <-done }, nil
}

func auditLoop(ctx context.Context, fd int, c *traffic.Collector, annotate func(*traffic.Event), pending *[][]byte, queue uint16, gate *inspectionGate) (result error) {
	buf := make([]byte, 128<<10)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	// A single reader owns NFQUEUE sequence accounting. Decode the next
	// burst while the FIFO writer commits the previous one. There is only
	// one outstanding commit, including during cancellation and FD handoff.
	var nextLog time.Time
	buffers := auditBuffers(auditQueueDepth())
	jobs := make(chan *auditBurst)
	done := make(chan error, 1)
	durable := context.WithoutCancel(ctx)
	pace := os.Getenv("GFW_AUDIT_BACKPRESSURE") == "1"
	go func() {
		defer close(done)
		var verdicts [128 * 32]byte
		for job := range jobs {
			pass := c.CommitPackets(durable, job.events[:job.n]) == nil
			err := sendAuditVerdicts(ctx, pace, gate, c, fd, verdicts[:], job.ids[:job.n], pass, queue)
			clear(job.events[:job.n])
			done <- err
		}
	}()
	busy := false
	defer func() {
		close(jobs)
		for err := range done {
			result = errors.Join(result, err)
		}
	}()
	receive := func(job *auditBurst, until time.Time) error {
		for job.canRead(ctx, until) {
			var n int
			if len(*pending) > 0 {
				n = copy(buf, (*pending)[0])
				(*pending)[0] = nil
				*pending = (*pending)[1:]
			} else {
				var from unix.Sockaddr
				var err error
				n, from, err = unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
				if err == unix.EAGAIN {
					break
				}
				if err == unix.EINTR {
					continue
				}
				if err == unix.ENOBUFS {
					c.AuditError()
					continue
				}
				if err != nil {
					return err
				}
				if from.(*unix.SockaddrNetlink).Pid != 0 {
					continue
				}
				// An asynchronous verdict error (e.g. queue flushed on table
				// replacement) is not a new packet. Keep the remaining batch.
				if n >= 20 && native.Uint16(buf[4:]) == unix.NLMSG_ERROR {
					if code := int32(native.Uint32(buf[16:])); code != 0 {
						c.AuditError()
						if !time.Now().Before(nextLog) {
							slog.Error("NFQUEUE verdict error", "queue", queue, "packet_id", native.Uint32(buf[8:]), "errno", -int64(code))
							nextLog = time.Now().Add(time.Second)
						}
					}
					continue
				}
			}
			if n < 20 || native.Uint16(buf[4:]) != packetMsg || network.Uint16(buf[18:]) != queue || int(native.Uint32(buf)) > n {
				return errors.New("invalid audit message")
			}
			a := attributes(buf[20:n])
			if len(a[1]) < 7 {
				return errors.New("missing NFQUEUE id")
			}
			id := network.Uint32(a[1])
			number := func(v []byte) uint32 {
				if len(v) == 4 {
					return network.Uint32(v)
				}
				return 0
			}
			// NFQA_SKB_INFO, NFQA_SKB_GSO. Absence does not rule out prior segmentation.
			queueID := c.ObserveQueueID(id, number(a[14])&2 != 0)
			ctInfo := number(a[12])
			e, ok := c.PacketObservation(a[10], a[11], ctInfo == 3 || ctInfo == 4, number(a[5]), number(a[6]))
			if !ok || int(number(a[13])) > len(a[10]) {
				c.AuditRejected()
				if err := verdictQueue(fd, queue, id, false); err != nil {
					return err
				}
				continue
			}
			e.QueueIDPlusOne = queueID
			e.SetKernelStamp(a[4])
			e.SetTicket(number(a[3])) // NFQA_MARK
			job.put(job.n, id, e, annotate)
			job.n++
		}
		return nil
	}
	current := 0
	next := time.Now()
	for ctx.Err() == nil || len(*pending) > 0 {
		if !time.Now().Before(next) {
			if data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue"); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					f := strings.Fields(line)
					if len(f) >= 7 && f[0] == strconv.Itoa(int(queue)) {
						a, ea := strconv.ParseUint(f[5], 10, 32)
						b, eb := strconv.ParseUint(f[6], 10, 32)
						if ea == nil && eb == nil {
							c.SampleAuditDrops(uint32(a), uint32(b))
						}
					}
				}
			}
			next = time.Now().Add(time.Second)
		}
		if len(*pending) == 0 {
			n, err := unix.Poll(poll, 200)
			if err == unix.EINTR || err == nil && n == 0 {
				continue
			}
			if err != nil {
				return err
			}
		}
		if busy {
			select {
			case err := <-done:
				if err != nil {
					return err
				}
				busy = false
			default:
			}
		}
		job := &buffers[current]
		var previous <-chan error
		if busy {
			previous = done
		}
		if err := job.gather(ctx, previous, receive); err != nil {
			// A socket error must not discard the valid prefix already
			// observed in this burst. No ACCEPT on the failing descriptor.
			if job.n > 0 {
				err = errors.Join(err, c.CommitPackets(durable, job.events[:job.n]))
			}
			return err
		}
		if job.n == 0 {
			continue
		}
		jobs <- job
		busy = true
		current ^= 1
	}
	return nil
}

func sendAuditVerdicts(ctx context.Context, pace bool, gate *inspectionGate, c *traffic.Collector, fd int, verdicts []byte, ids []uint32, pass bool, queue uint16) error {
	size := len(ids)
	for start := 0; start < size; start += 128 {
		if pace && pass {
			startTime := time.Now()
			gate.wait(ctx, int(queue)-AuditQueue, min(128, size-start))
			c.RecordInspectionGate(startTime, min(128, size-start))
		}
		messages := queueVerdicts(queue, verdicts, ids[start:min(start+128, size)], pass)
		if err := sendVerdicts(fd, messages); err != nil {
			return err
		}
	}

	return nil
}

// A single datagram carries independent verdicts for exactly the packet IDs
// included in this commit. NFQNL_MSG_VERDICT_BATCH would also release earlier
// uncommitted IDs if a message was lost or the kernel counter wrapped.
func auditVerdicts(buf []byte, ids []uint32, pass bool) []byte {
	return queueVerdicts(AuditQueue, buf, ids, pass)
}
func queueVerdicts(queue uint16, buf []byte, ids []uint32, pass bool) []byte {
	out := buf[:0]
	for _, id := range ids {
		out = appendVerdict(out, queue, id, pass, 0)
	}
	return out
}

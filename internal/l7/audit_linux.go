package l7

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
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
func StartAnnotatedAudit(c *traffic.Collector, annotate func(*traffic.Event)) (func(), error) {
	fd, err := listenQueue(AuditQueue)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.SetAuditReady(true)
	go func() {
		defer close(done)
		defer unix.Close(fd)
		defer c.SetAuditReady(false)
		if err := auditLoop(ctx, fd, c, annotate); err != nil && ctx.Err() == nil {
			c.AuditError()
		}
	}()
	return func() { cancel(); <-done }, nil
}

func auditLoop(ctx context.Context, fd int, c *traffic.Collector, annotate func(*traffic.Event)) error {
	buf := make([]byte, 128<<10)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	// Drain an existing burst without waiting for more packets. Keep half
	// of the 4096-entry kernel queue free while the FULL WAL commit runs.
	const maxBatch = 2048
	var ids [maxBatch]uint32
	var verdicts [256 * 32]byte
	batch := make([]traffic.Event, maxBatch)
	// Each newly bound socket has fresh 32-bit counters. Keep the collector
	// totals across worker restarts and handle wrap on either counter.
	var kernelDrops, userDrops uint32
	next := time.Now()
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			if data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue"); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					f := strings.Fields(line)
					if len(f) >= 7 && f[0] == strconv.Itoa(AuditQueue) {
						a, ea := strconv.ParseUint(f[5], 10, 32)
						b, eb := strconv.ParseUint(f[6], 10, 32)
						if ea == nil && eb == nil {
							c.AuditDrops(uint64(uint32(a)-kernelDrops) + uint64(uint32(b)-userDrops))
							kernelDrops, userDrops = uint32(a), uint32(b)
						}
					}
				}
			}
			next = time.Now().Add(time.Second)
		}
		n, err := unix.Poll(poll, 200)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil {
			return err
		}
		size := 0
		for size < len(batch) {
			n, from, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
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
			if n < 20 || native.Uint16(buf[4:]) != packetMsg || network.Uint16(buf[18:]) != AuditQueue || int(native.Uint32(buf)) > n {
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
			ctInfo := number(a[12])
			e, ok := c.PacketObservation(a[10], a[11], ctInfo == 3 || ctInfo == 4, number(a[5]), number(a[6]))
			if !ok || int(number(a[13])) > len(a[10]) {
				c.AuditRejected()
				if err := verdictQueue(fd, AuditQueue, id, false); err != nil {
					return err
				}
				continue
			}
			if annotate != nil {
				annotate(&e)
			}
			ids[size], batch[size] = id, e
			size++
		}
		if size == 0 {
			continue
		}
		pass := c.CommitPackets(ctx, batch[:size]) == nil
		for start := 0; start < size; start += 256 {
			messages := auditVerdicts(verdicts[:], ids[start:min(start+256, size)], pass)
			if err := unix.Sendto(fd, messages, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
				return err
			}
		}
		clear(batch[:size])
	}
	return nil
}

// A single datagram carries independent verdicts for exactly the packet IDs
// included in this commit. NFQNL_MSG_VERDICT_BATCH would also release earlier
// uncommitted IDs if a message was lost or the kernel counter wrapped.
func auditVerdicts(buf []byte, ids []uint32, pass bool) []byte {
	out := buf[:0]
	var action uint32
	if pass {
		action = 1
	}
	for _, id := range ids {
		msg := buf[len(out) : len(out)+32]
		clear(msg)
		native.PutUint32(msg, 32)
		native.PutUint16(msg[4:], verdictMsg)
		native.PutUint16(msg[6:], unix.NLM_F_REQUEST)
		network.PutUint16(msg[18:], AuditQueue)
		native.PutUint16(msg[20:], 12)
		native.PutUint16(msg[22:], 2)
		network.PutUint32(msg[24:], action)
		network.PutUint32(msg[28:], id)
		out = buf[:len(out)+32]
	}
	return out
}

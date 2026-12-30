package l7

import (
	"context"
	"errors"
	"log/slog"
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
	var pending [][]byte
	bind := func(ctx context.Context) (int, error) {
		ready, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := c.WaitForNFLOG(ready); err != nil {
			return -1, errors.New("NFLOG не подтвердил готовность службы аудита")
		}
		if fd := c.TakeAuditFD(); fd >= 0 {
			return fd, nil
		}
		return openQueue(AuditQueue, &pending)
	}
	fd, err := bind(context.Background())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.SetAuditReady(true)
	go func() {
		defer close(done)
		for {
			loopErr := auditLoop(ctx, fd, c, annotate, &pending)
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
	return func() { cancel(); <-done }, nil
}

func auditLoop(ctx context.Context, fd int, c *traffic.Collector, annotate func(*traffic.Event), pending *[][]byte) error {
	buf := make([]byte, 128<<10)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	// Drain an existing burst without waiting for more packets. Keep half
	// of the 4096-entry kernel queue free while the FULL WAL commit runs.
	const maxBatch = 2048
	var ids [maxBatch]uint32
	var nextLog time.Time
	var verdicts [256 * 32]byte
	batch := make([]traffic.Event, maxBatch)
	next := time.Now()
	for ctx.Err() == nil || len(*pending) > 0 {
		if !time.Now().Before(next) {
			if data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue"); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					f := strings.Fields(line)
					if len(f) >= 7 && f[0] == strconv.Itoa(AuditQueue) {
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
		size := 0
		for size < len(batch) {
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
							slog.Error("NFQUEUE verdict error", "queue", AuditQueue, "packet_id", native.Uint32(buf[8:]), "errno", -int64(code))
							nextLog = time.Now().Add(time.Second)
						}
					}
					continue
				}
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
			// NFQA_SKB_INFO, NFQA_SKB_GSO. Absence does not rule out prior segmentation.
			queueID := c.ObserveQueueID(id, number(a[14])&2 != 0)
			ctInfo := number(a[12])
			e, ok := c.PacketObservation(a[10], a[11], ctInfo == 3 || ctInfo == 4, number(a[5]), number(a[6]))
			if !ok || int(number(a[13])) > len(a[10]) {
				c.AuditRejected()
				if err := verdictQueue(fd, AuditQueue, id, false); err != nil {
					return err
				}
				continue
			}
			e.QueueIDPlusOne = queueID
			e.SetKernelStamp(a[4])
			e.SetTicket(number(a[3])) // NFQA_MARK
			if annotate != nil {
				annotate(&e)
			}
			ids[size], batch[size] = id, e
			size++
		}
		if size == 0 {
			continue
		}
		pass := c.CommitPackets(context.WithoutCancel(ctx), batch[:size]) == nil
		for start := 0; start < size; start += 256 {
			var err error
			messages := auditVerdicts(verdicts[:], ids[start:min(start+256, size)], pass)
			for {
				err = unix.Sendto(fd, messages, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
				if err != unix.EINTR {
					break
				}
			}
			if err != nil {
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
		native.PutUint32(msg[8:], id) // nlmsg_seq is echoed even in capped error replies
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

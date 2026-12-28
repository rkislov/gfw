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
		if err := auditLoop(ctx, fd, c); err != nil && ctx.Err() == nil {
			c.AuditError()
		}
	}()
	return func() { cancel(); <-done }, nil
}

func auditLoop(ctx context.Context, fd int, c *traffic.Collector) error {
	buf := make([]byte, 128<<10)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var ids [256]uint32
	var batch [256]traffic.Event
	next := time.Now()
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			if data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue"); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					f := strings.Fields(line)
					if len(f) >= 7 && f[0] == strconv.Itoa(AuditQueue) {
						a, _ := strconv.ParseUint(f[5], 10, 64)
						b, _ := strconv.ParseUint(f[6], 10, 64)
						c.AuditDrops(a + b)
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
			ids[size], batch[size] = id, e
			size++
		}
		if size == 0 {
			continue
		}
		pass := c.CommitPackets(ctx, batch[:size]) == nil
		for _, id := range ids[:size] {
			if err := verdictQueue(fd, AuditQueue, id, pass); err != nil {
				return err
			}
		}
	}
	return nil
}

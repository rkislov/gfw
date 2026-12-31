package agent

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
	"golang.org/x/sys/unix"
)

// Only these two GFW forward hooks share the same pre-SNAT, post-DNAT
// tuple. A queue range (including fail-open), another modulus or an
// unrecognised statement disables the per-worker pacing optimisation.
func inspectionLayoutOK(lanes int, audit, ips string) bool {
	if lanes < 2 || lanes > 4 {
		return false
	}
	body := func(raw, table, chain string) []string {
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		for i := range lines {
			lines[i] = strings.TrimSpace(lines[i])
		}
		n := len(lines)
		if n < 6 || lines[0] != "table inet "+table+" {" || lines[1] != "chain "+chain+" {" || lines[n-2] != "}" || lines[n-1] != "}" {
			return nil
		}
		return lines[2 : n-2]
	}
	a, b := body(audit, "gfw", "packet_audit"), body(ips, "gfw_ips", "inspect")
	if len(a) != 2 || queueWidth(a[1]) != lanes || len(b) < 2 {
		return false
	}
	switch a[0] {
	case "type filter hook forward priority -5; policy drop;", "type filter hook forward priority filter - 5; policy drop;":
	default:
		return false
	}
	switch b[0] {
	case "type filter hook forward priority 10; policy drop;", "type filter hook forward priority 10; policy accept;",
		"type filter hook forward priority filter + 10; policy drop;", "type filter hook forward priority filter + 10; policy accept;":
	default:
		return false
	}
	// nft may elide the parentheses around the RHS of the label match.
	allowed := map[string]int{"": -1, "iifname @monitored ": 44000, "iifname != @monitored oifname @monitored ": 44000}
	for _, profile := range inspection.All() {
		offset := 0 // explicit no-inspection override
		if profile.Inspect() {
			offset = 44000 + profile.ID()*4
		}
		match := policy.InspectionMatch(profile)
		allowed[match+" "] = offset
		allowed[strings.TrimSuffix(strings.Replace(match, " == (", " == ", 1), ")")+" "] = offset
	}
	queued := false
	for _, line := range b[1:] {
		rule, comment, hasComment := strings.Cut(line, " comment ")
		if hasComment && comment != `"inspected"` && comment != `"files"` {
			return false
		}
		match, action, found := strings.Cut(rule, "counter ")
		offset, known := allowed[match]
		if !found || !known {
			return false
		}
		if offset == 0 && action == "return" {
			continue
		}
		num, ok := strings.CutPrefix(action, "queue to symhash mod "+strconv.Itoa(lanes)+" offset ")
		id, err := strconv.Atoi(num)
		if !ok || err != nil || len(num) != 5 || id < 44000 || id > 44048 || id%4 != 0 || offset != -1 && id != offset {
			return false
		}
		queued = true
	}
	return queued
}

func readInspectionLayout(ctx context.Context, lanes int) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	read := func(table, chain string) string {
		cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-s", "-nn", "list", "chain", "inet", table, chain)
		out := &limitedBuffer{limit: 64 << 10}
		cmd.Stdout = out
		if cmd.Run() != nil {
			return ""
		}
		return out.String()
	}
	audit := read("gfw", "packet_audit")
	return audit != "" && inspectionLayoutOK(lanes, audit, read("gfw_ips", "inspect"))
}

// Subscribe before reading either chain. Any notification, including a
// lost datagram, invalidates the pair. Drain and debounce transactions
// before querying again. No packet reader waits for nft or netlink here.
func watchInspectionLayout(lanes int) (*atomic.Bool, func()) {
	enabled := new(atomic.Bool)
	if lanes < 2 || lanes > 4 {
		return enabled, func() {}
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return enabled, func() {}
	}
	if unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)}) != nil {
		unix.Close(fd)
		return enabled, func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer unix.Close(fd)
		set := func(on bool) {
			if enabled.Swap(on) != on {
				slog.Info("Раздельное управление очередями IPS", "enabled", on, "lanes", lanes)
			}
		}
		defer set(false)
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		var next, earliest time.Time
		var scratch [1]byte
		for ctx.Err() == nil {
			n, err := unix.Poll(poll, 100)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || poll[0].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
				return
			}
			if n > 0 {
				set(false)
				for ctx.Err() == nil {
					_, _, err = unix.Recvfrom(fd, scratch[:], unix.MSG_DONTWAIT)
					if err == unix.EAGAIN {
						break
					}
					if err != nil && err != unix.ENOBUFS && err != unix.EINTR {
						return
					}
				}
				next = time.Now().Add(250 * time.Millisecond)
				continue
			}
			if now := time.Now(); now.Before(next) || now.Before(earliest) {
				continue
			}
			ok := readInspectionLayout(ctx, lanes)
			earliest = time.Now().Add(2 * time.Second)
			// A replacement queued between the two dumps makes them
			// inconsistent. Leave it pending for the normal drain path.
			n, err = unix.Poll(poll, 0)
			set(ok && n == 0 && err == nil && ctx.Err() == nil)
			if err != nil && err != unix.EINTR {
				return
			}
			next = time.Now().Add(30 * time.Second)
		}
	}()
	return enabled, func() { cancel(); <-done }
}

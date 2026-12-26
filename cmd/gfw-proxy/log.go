package main

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

// Only our fixed five-field format enters the panel. Discard paths, headers
// and arbitrary server diagnostics. Keep a bounded window, never a log file.
type accessLog struct {
	mu       sync.Mutex
	stats    proxy.Stats
	partial  []byte
	overflow bool
}

func (a *accessLog) Write(data []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	total := len(data)
	for len(data) > 0 {
		row, tail, ok := bytes.Cut(data, []byte("\n"))
		if len(row)+len(a.partial) > 512 {
			a.overflow = true
		}
		if !a.overflow {
			a.partial = append(a.partial, row...)
		}
		if !ok {
			break
		}
		if !a.overflow {
			a.record(string(a.partial))
		}
		a.overflow = false
		a.partial = a.partial[:0]
		data = tail
	}
	return total, nil
}
func (a *accessLog) record(line string) {
	f := strings.Fields(line)
	if len(f) != 5 || f[0] != "GFW" || len(f[2]) > 64 {
		return
	}
	ip, e := netip.ParseAddr(f[1])
	status, se := strconv.Atoi(f[3])
	n, ne := strconv.ParseInt(f[4], 10, 64)
	if e != nil || se != nil || ne != nil || n < 0 || status < 0 || status > 599 {
		return
	}
	v := &a.stats
	v.Requests++
	v.Bytes += uint64(n)
	if status >= 400 {
		v.Failures++
	}
	if len(v.Recent) >= 80 {
		copy(v.Recent, v.Recent[1:])
		v.Recent = v.Recent[:79]
	}
	v.Recent = append(v.Recent, proxy.Access{At: time.Now().Unix(), Client: ip.String(), Service: f[2], Status: status, Bytes: n})
}
func (a *accessLog) snapshot() proxy.Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	v := a.stats
	v.Recent = append([]proxy.Access(nil), v.Recent...)
	return v
}

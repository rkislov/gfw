//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
	"golang.org/x/sys/unix"
)

type wanRuntime struct {
	states    []wanHealth
	nextProbe time.Time
	results   chan []wanSample
	dirty     bool
}

func enabledWAN(c netconfig.Config) bool { return c.MultiWAN != nil && c.MultiWAN.Enabled }

func (m *Manager) activateWAN(c, previous netconfig.Config) error {
	if !enabledWAN(c) && !enabledWAN(previous) && len(m.wanRuntime.states) == 0 {
		return nil
	}
	m.wanRuntime = wanRuntime{}
	m.wanStatus = nil
	m.wanError = ""
	if !enabledWAN(c) {
		return installWAN(wanPlan{})
	}
	if err := netconfig.Validate(c); err != nil {
		m.wanError = err.Error()
		return err
	}
	for _, w := range c.MultiWAN.WANs {
		m.wanRuntime.states = append(m.wanRuntime.states, wanHealth{WANStatus: WANStatus{
			Name: w.Label(), Interface: w.Interface, Gateway: w.Gateway, State: "checking",
		}})
	}
	return m.wanStep(c, true)
}

func (m *Manager) maintainMultiWAN() error {
	if m.network == nil {
		return nil
	}
	c := m.networkConfig()
	if p := m.j.Pending; p != nil && p.Network != nil {
		c = p.Network.Target
	}
	if !enabledWAN(c) {
		return nil
	}
	if len(m.wanRuntime.states) == 0 {
		return m.activateWAN(c, netconfig.Empty())
	}
	return m.wanStep(c, false)
}

// Probe batches never hold the manager lock while waiting for the network.
// Replacing the runtime on rollback detaches the old buffered result channel.
func (m *Manager) wanStep(c netconfig.Config, force bool) error {
	rt := &m.wanRuntime
	cfg := c.MultiWAN
	now := m.now()
	select {
	case samples := <-rt.results:
		rt.results = nil
		for i, s := range samples {
			rt.states[i].observe(cfg, cfg.WANs[i], s, now)
		}
		rt.dirty = true
	default:
	}
	if force || rt.dirty {
		rt.dirty = true
		plan, err := buildWANPlan(c, rt.states)
		if err == nil {
			err = installWAN(plan)
		}
		before := m.wanStatus
		m.wanStatus = make([]WANStatus, len(rt.states))
		for i, h := range rt.states {
			m.wanStatus[i] = h.WANStatus
		}
		if err != nil {
			m.wanError = err.Error()
			for i := range m.wanStatus {
				m.wanStatus[i].Active = false
				m.wanStatus[i].Groups = nil
			}
			return err
		}
		m.recordWANChanges(before)
		rt.dirty = false
		m.wanError = ""
	}
	if rt.results == nil && !now.Before(rt.nextProbe) {
		rt.results = make(chan []wanSample, 1)
		rt.nextProbe = now.Add(time.Duration(cfg.IntervalSeconds) * time.Second)
		go probeBatch(*cfg, rt.results)
	}
	return nil
}

func probeBatch(m netconfig.MultiWAN, out chan<- []wanSample) {
	type result struct {
		i      int
		sample wanSample
	}
	done := make(chan result, len(m.WANs))
	samples := make([]wanSample, len(m.WANs))
	for i, w := range m.WANs {
		go func() { done <- result{i, probeWAN(w, time.Duration(m.TimeoutMillis)*time.Millisecond)} }()
	}
	for range samples {
		r := <-done
		samples[r.i] = r.sample
	}
	out <- samples
}

func probeWAN(w netconfig.WAN, timeout time.Duration) wanSample {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	results := make(chan wanSample, len(w.Targets))
	for _, target := range w.Targets {
		go func() {
			d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
				var inner error
				if err := raw.Control(func(fd uintptr) {
					inner = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, w.Interface)
				}); err != nil {
					return err
				}
				return inner
			}}
			start := time.Now()
			conn, err := d.DialContext(ctx, fmt.Sprintf("tcp%d", w.Family()), target)
			elapsed := time.Since(start)
			if err == nil {
				conn.Close()
			}
			results <- wanSample{elapsed, err}
		}()
	}
	for range w.Targets {
		r := <-results
		if r.err == nil {
			return r
		}
	}
	return wanSample{err: errors.New("нет ответа")}
}

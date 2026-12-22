//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type wanRuntime struct {
	config    string
	nextProbe time.Time
	states    map[string]WANStatus
	applied   string
}

func wanKey(w netconfig.WAN) string { return w.Interface + "/" + w.Gateway }

func (m *Manager) maintainMultiWAN() error {
	if m.network == nil || m.j.Pending != nil && m.j.Pending.Network != nil {
		return nil
	}
	c := m.networkConfig()
	if c.MultiWAN == nil || !c.MultiWAN.Enabled {
		if m.wanRuntime.config != "" {
			if err := syncWANRoutes(c, nil, ""); err != nil {
				return err
			}
			m.wanRuntime = wanRuntime{}
			m.wanStatus = nil
		}
		return nil
	}
	raw, _ := json.Marshal(c.MultiWAN)
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	if hash != m.wanRuntime.config {
		m.wanRuntime = wanRuntime{config: hash, states: map[string]WANStatus{}}
		for _, w := range c.MultiWAN.WANs {
			m.wanRuntime.states[wanKey(w)] = WANStatus{Interface: w.Interface, Gateway: w.Gateway, State: "checking"}
		}
	}
	now := time.Now()
	if !now.Before(m.wanRuntime.nextProbe) {
		type result struct {
			wan netconfig.WAN
			ok  bool
			err error
		}
		results := make(chan result, len(c.MultiWAN.WANs))
		for _, wan := range c.MultiWAN.WANs {
			go func(w netconfig.WAN) {
				ok, err := probeWAN(w, time.Duration(c.MultiWAN.TimeoutMillis)*time.Millisecond)
				results <- result{w, ok, err}
			}(wan)
		}
		for range c.MultiWAN.WANs {
			r := <-results
			key := wanKey(r.wan)
			s := m.wanRuntime.states[key]
			s.CheckedAt = now.UTC()
			s.Error = ""
			if r.ok {
				s.Successes++
				s.Failures = 0
				if s.State == "checking" || s.State == "unknown" || s.State == "healthy" || s.Successes >= c.MultiWAN.RecoveryCount {
					s.State = "healthy"
				}
			} else {
				s.Failures++
				s.Successes = 0
				if r.err != nil {
					s.Error = r.err.Error()
				}
				if s.Failures >= c.MultiWAN.FailureCount {
					s.State = "down"
				} else {
					s.State = "degraded"
				}
			}
			m.wanRuntime.states[key] = s
		}
		m.wanRuntime.nextProbe = now.Add(time.Duration(c.MultiWAN.IntervalSeconds) * time.Second)
	}
	alive := map[string]bool{}
	for _, w := range c.MultiWAN.WANs {
		alive[wanKey(w)] = m.wanRuntime.states[wanKey(w)].State != "down"
	}
	stateKey := routeStateKey(*c.MultiWAN, alive)
	if stateKey != m.wanRuntime.applied {
		if err := syncWANRoutes(c, alive, c.MultiWAN.Mode); err != nil {
			return err
		}
		m.wanRuntime.applied = stateKey
	}
	statuses := make([]WANStatus, 0, len(c.MultiWAN.WANs))
	preferred := -1
	for i, w := range c.MultiWAN.WANs {
		if alive[wanKey(w)] && (preferred < 0 || w.Metric < c.MultiWAN.WANs[preferred].Metric) {
			preferred = i
		}
	}
	for _, w := range c.MultiWAN.WANs {
		s := m.wanRuntime.states[wanKey(w)]
		s.Active = alive[wanKey(w)] && (c.MultiWAN.Mode == "balance" || c.MultiWAN.WANs[preferred].Interface == w.Interface && c.MultiWAN.WANs[preferred].Gateway == w.Gateway)
		statuses = append(statuses, s)
	}
	m.wanStatus = statuses
	return nil
}

func routeStateKey(c netconfig.MultiWAN, alive map[string]bool) string {
	keys := []string{c.Mode}
	for _, w := range c.WANs {
		keys = append(keys, wanKey(w)+":"+fmt.Sprint(alive[wanKey(w)]))
	}
	sort.Strings(keys[1:])
	return strings.Join(keys, "|")
}

func probeWAN(w netconfig.WAN, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct{ err error }
	results := make(chan result, len(w.Targets))
	for _, target := range w.Targets {
		go func(target string) {
			targetCtx, stop := context.WithTimeout(ctx, timeout)
			defer stop()
			d := net.Dialer{Timeout: timeout}
			d.ControlContext = func(_ context.Context, _, _ string, raw syscall.RawConn) error {
				var controlErr error
				if err := raw.Control(func(fd uintptr) {
					controlErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, unix.SO_BINDTODEVICE, w.Interface)
				}); err != nil {
					return err
				}
				return controlErr
			}
			conn, err := d.DialContext(targetCtx, "tcp", target)
			if err == nil {
				_ = conn.Close()
			}
			results <- result{err: err}
		}(target)
	}
	var last error
	for range w.Targets {
		r := <-results
		if r.err == nil {
			return true, nil
		}
		last = r.err
	}
	if last == nil {
		last = errors.New("проверки доступности не прошли")
	}
	return false, last
}

func syncWANRoutes(c netconfig.Config, alive map[string]bool, mode string) error {
	mw := c.MultiWAN
	if mw == nil {
		mode = ""
	}
	type candidate struct {
		wan     netconfig.WAN
		index   int
		family  int
		gateway net.IP
	}
	candidates := []candidate{}
	byKey := map[string]candidate{}
	for _, w := range func() []netconfig.WAN {
		if mw == nil {
			return nil
		}
		return mw.WANs
	}() {
		link, err := netlink.LinkByName(w.Interface)
		if err != nil {
			return err
		}
		gw, _ := netip.ParseAddr(w.Gateway)
		family := unix.AF_INET6
		if gw.Is4() {
			family = unix.AF_INET
		}
		v := candidate{w, link.Attrs().Index, family, net.ParseIP(gw.String())}
		candidates = append(candidates, v)
		byKey[wanKey(w)] = v
	}
	owned := map[string]candidate{}
	for _, r := range c.Routes {
		p, _ := netip.ParsePrefix(r.Destination)
		if !p.IsValid() || p.Bits() != 0 {
			continue
		}
		for _, w := range func() []netconfig.WAN {
			if mw == nil {
				return nil
			}
			return mw.WANs
		}() {
			if w.Interface == r.Interface && w.Gateway == r.Gateway && w.Metric == r.Metric {
				owned[wanKey(w)] = byKey[wanKey(w)]
			}
		}
	}
	if mw == nil {
		for _, r := range c.Routes {
			p, _ := netip.ParsePrefix(r.Destination)
			if p.IsValid() && p.Bits() == 0 {
				link, e := netlink.LinkByName(r.Interface)
				if e != nil {
					return e
				}
				gw := net.ParseIP(r.Gateway)
				family := unix.AF_INET6
				if p.Addr().Is4() {
					family = unix.AF_INET
				}
				owned[fmt.Sprintf("%s/%s", r.Interface, r.Gateway)] = candidate{netconfig.WAN{Interface: r.Interface, Gateway: r.Gateway, Metric: r.Metric}, link.Attrs().Index, family, gw}
			}
		}
	}
	allRoutes := []netlink.Route{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteList(nil, family)
		if err != nil {
			return err
		}
		allRoutes = append(allRoutes, routes...)
	}
	matchHop := func(index int, gw net.IP) bool {
		for _, v := range owned {
			if v.index == index && v.gateway.Equal(gw) {
				return true
			}
		}
		return false
	}
	old := []netlink.Route{}
	for _, r := range allRoutes {
		if r.Table != unix.RT_TABLE_MAIN || r.Dst != nil && (r.Dst.IP.IsUnspecified() == false || maskBits(r.Dst.Mask) != 0) {
			continue
		}
		if r.LinkIndex != 0 && matchHop(r.LinkIndex, r.Gw) {
			old = append(old, r)
			continue
		}
		if len(r.MultiPath) > 0 {
			all := true
			some := false
			for _, n := range r.MultiPath {
				if !matchHop(n.LinkIndex, n.Gw) {
					all = false
					break
				}
				some = true
			}
			if all && some {
				old = append(old, r)
			}
		}
	}
	newRoutes := []netlink.Route{}
	if mode == "balance" {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			var hops []*netlink.NexthopInfo
			metric := 65536
			for _, v := range candidates {
				if v.family != family || !alive[wanKey(v.wan)] {
					continue
				}
				hops = append(hops, &netlink.NexthopInfo{LinkIndex: v.index, Gw: v.gateway, Hops: v.wan.Weight - 1})
				if v.wan.Metric < metric {
					metric = v.wan.Metric
				}
			}
			if len(hops) == 0 {
				continue
			}
			dst := net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			if family == unix.AF_INET6 {
				dst = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
			}
			r := netlink.Route{Dst: &dst, Family: family, Table: unix.RT_TABLE_MAIN, Protocol: 186, Priority: metric}
			if len(hops) == 1 {
				r.LinkIndex = hops[0].LinkIndex
				r.Gw = hops[0].Gw
			} else {
				r.MultiPath = hops
			}
			newRoutes = append(newRoutes, r)
		}
	} else {
		for key, v := range owned {
			if alive != nil && !alive[key] {
				continue
			}
			for _, r := range c.Routes {
				p, _ := netip.ParsePrefix(r.Destination)
				if p.IsValid() && p.Bits() == 0 && r.Interface == v.wan.Interface && r.Gateway == v.wan.Gateway && r.Metric == v.wan.Metric {
					newRoutes = append(newRoutes, netlink.Route{LinkIndex: v.index, Gw: v.gateway, Family: v.family, Table: unix.RT_TABLE_MAIN, Protocol: 186, Priority: v.wan.Metric})
					break
				}
			}
		}
	}
	for i := range old {
		if err := netlink.RouteDel(&old[i]); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("удаление управляемого default route: %w", err)
		}
	}
	for i := range newRoutes {
		if err := netlink.RouteReplace(&newRoutes[i]); err != nil {
			for j := range old {
				_ = netlink.RouteReplace(&old[j])
			}
			return fmt.Errorf("установка маршрута Multi-WAN: %w", err)
		}
	}
	return nil
}

func maskBits(mask net.IPMask) int { ones, _ := mask.Size(); return ones }

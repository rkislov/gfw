//go:build linux

package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// Run only in a disposable container with --network none. Each peer lives
// in its own network namespace, both advertising the same test endpoint.
func TestWANIsolated(t *testing.T) {
	if os.Getenv("GFW_WAN_LAB") != "1" {
		t.Skip("requires isolated network namespaces")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	base, e := netns.Get()
	must(e)
	defer base.Close()
	links, e := netlink.LinkList()
	must(e)
	for _, l := range links {
		if l.Attrs().Name != "lo" && l.Attrs().Flags&net.FlagUp != 0 {
			t.Fatal("requires --network none")
		}
	}
	up := func(name string, ip string) {
		l, e := netlink.LinkByName(name)
		must(e)
		must(netlink.LinkSetUp(l))
		a, e := netlink.ParseAddr(ip)
		must(e)
		must(netlink.AddrAdd(l, a))
	}
	var servers []net.Listener
	var primary netns.NsHandle
	provider := func(name, local, gw string) {
		peer := name + "p"
		must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peer}))
		up(name, local)
		other, e := netns.New()
		must(e)
		if name == "wan0" {
			primary = other
		} else {
			defer other.Close()
		}
		must(netns.Set(base))
		l, e := netlink.LinkByName(peer)
		must(e)
		must(netlink.LinkSetNsFd(l, int(other)))
		must(netns.Set(other))
		defer func() { must(netns.Set(base)) }()
		up(peer, gw)
		up("lo", "203.0.113.8/32")
		srv, e := net.Listen("tcp4", "203.0.113.8:8080")
		must(e)
		servers = append(servers, srv)
		go func() {
			for {
				c, err := srv.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	provider("wan0", "192.0.2.2/24", "192.0.2.1/24")
	provider("wan1", "198.51.100.2/24", "198.51.100.1/24")
	defer primary.Close()
	defer servers[1].Close()
	must(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan0"}}))
	up("lan0", "10.0.0.1/24")
	mw := &netconfig.MultiWAN{Enabled: true, Mode: "failover", FailureCount: 1, RecoveryCount: 2, IntervalSeconds: 5, TimeoutMillis: 500}
	for i, iface := range []string{"wan0", "wan1"} {
		mw.WANs = append(mw.WANs, netconfig.WAN{Interface: iface, Gateway: []string{"192.0.2.1", "198.51.100.1"}[i], Targets: []string{"203.0.113.8:8080"}, Metric: 100 + i, Weight: i + 1})
	}
	mw.Groups = []netconfig.GatewayGroup{{Name: "B", Family: 4, Members: []netconfig.GatewayMember{{Interface: "wan1", Tier: 1}, {Interface: "wan0", Tier: 2}}}}
	mw.Policies = []netconfig.WANPolicy{{Interface: "lan0", Source: "10.0.0.0/24", Protocol: "tcp", Port: 443, Group: "B"}, {Interface: "lan0", Source: "10.0.0.0/24", Protocol: "any", Group: "B"}}
	c := netconfig.Config{MultiWAN: mw, Interfaces: []netconfig.Link{{Name: "wan0", Addresses: []string{"192.0.2.2/24"}}, {Name: "wan1", Addresses: []string{"198.51.100.2/24"}}}}
	h := make([]wanHealth, 2)
	sync := func() {
		p, e := buildWANPlan(c, h)
		must(e)
		must(installWAN(p))
		snap, e := readWANPlan(true)
		must(e)
		if len(snap.rules) != len(p.rules) || len(snap.routes) != len(p.routes) {
			t.Fatalf("unexpected state %+v", snap)
		}
		for _, r := range p.rules {
			if !hasWANRule(snap, r) {
				t.Fatalf("missing rule %#v in %#v", r, snap.rules)
			}
		}
	}
	sync()
	route := func(opt netlink.RouteGetOptions, gw string) {
		r, e := netlink.RouteGetWithOptions(net.ParseIP("203.0.113.8"), &opt)
		must(e)
		if len(r) != 1 || r[0].Gw.String() != gw {
			t.Fatalf("got %v, want %s", r, gw)
		}
	}
	route(netlink.RouteGetOptions{}, "192.0.2.1")
	route(netlink.RouteGetOptions{Iif: "lan0", SrcAddr: net.ParseIP("10.0.0.3")}, "198.51.100.1")
	t.Log("LAN policy selects group B")
	mw.Groups[0].SDWAN = &netconfig.SDWAN{Strategy: "latency", LatencyMS: 50}
	mw.Groups[0].Members[1].Tier = 1
	sample := func(a, b int) {
		for i, v := range []int{a, b} {
			h[i].observe(mw, mw.WANs[i], wanSample{latency: time.Duration(v) * time.Millisecond}, time.Now())
		}
		sync()
	}
	marked := netlink.RouteGetOptions{Iif: "lan0", SrcAddr: net.ParseIP("10.0.0.3"), Mark: policy.GatewayMark("group:B")}
	sample(10, 30)
	sample(10, 30)
	route(marked, "192.0.2.1")
	sample(250, 30)
	route(marked, "198.51.100.1")
	route(netlink.RouteGetOptions{}, "192.0.2.1")
	sample(250, 250)
	if _, err := netlink.RouteGetWithOptions(net.ParseIP("203.0.113.8"), &marked); err == nil {
		t.Fatal("traffic leaked out of group without SLA")
	}
	mw.Groups[0].SDWAN = nil
	mw.Groups[0].Members[1].Tier = 2
	h = make([]wanHealth, 2)
	sync()
	t.Log("SD-WAN latency selection, failover, no leakage and default isolation OK")
	route(netlink.RouteGetOptions{Iif: "lan0", SrcAddr: net.ParseIP("10.0.0.3"), Mark: policy.GatewayMark("wan:wan0")}, "192.0.2.1")
	route(netlink.RouteGetOptions{Iif: "lan0", SrcAddr: net.ParseIP("10.0.0.3"), Mark: policy.GatewayMark("group:B")}, "198.51.100.1")
	t.Log("firewall marks select WAN or group ahead of policy")
	_, prefix, _ := net.ParseCIDR("203.0.113.0/24")
	bgp := netlink.Route{Dst: prefix, Gw: net.ParseIP("198.51.100.1"), Protocol: 186, Priority: 20}
	must(netlink.RouteAdd(&bgp))
	sync()
	route(netlink.RouteGetOptions{Mark: policy.GatewayMark("wan:wan0")}, "198.51.100.1")
	must(installWAN(wanPlan{}))
	route(netlink.RouteGetOptions{}, "198.51.100.1")
	must(netlink.RouteDel(&bgp))
	sync()
	t.Log("BGP retained during Multi-WAN reconciliation and cleanup")
	dhcp := netlink.Route{Gw: net.ParseIP("192.0.2.1"), Protocol: 16, Priority: 100}
	must(netlink.RouteAdd(&dhcp))
	mw.WANs[0].Gateway = "auto"
	c.Interfaces[0].Addresses = nil
	sync()
	if h[0].Gateway != "192.0.2.1" {
		t.Fatal(h[0])
	}
	route(netlink.RouteGetOptions{}, "192.0.2.1")
	must(netlink.RouteDel(&dhcp))
	sync()
	route(netlink.RouteGetOptions{}, "198.51.100.1")
	if h[0].State != "down" {
		t.Fatal(h[0])
	}
	mw.WANs[0].Gateway = "192.0.2.1"
	c.Interfaces[0].Addresses = []string{"192.0.2.2/24"}
	h[0].State = "healthy"
	sync()
	t.Log("DHCP next hop and withdrawal OK")

	route(netlink.RouteGetOptions{SrcAddr: net.ParseIP("198.51.100.2")}, "198.51.100.1")
	for _, w := range mw.WANs {
		must(probeWAN(w, time.Second).err)
	}
	t.Log("bound probes and WAN reply routing OK")
	mw.Mode = "balance"
	sync()
	p, e := readWANPlan(false)
	must(e)
	for _, r := range p.routes {
		if r.Table == wanTable+24 && (len(r.MultiPath) != 2 || r.MultiPath[1].Hops != 1) {
			t.Fatalf("ECMP: %v", r)
		}
	}
	counts := map[string]int{}
	for i := 1; i <= 240; i++ {
		routes, e := netlink.RouteGet(net.IPv4(203, 0, 113, byte(i)))
		must(e)
		counts[routes[0].Gw.String()]++
	}
	if counts["192.0.2.1"] == 0 || counts["198.51.100.1"] == 0 {
		t.Fatal("only one ECMP path", counts)
	}
	t.Log("weighted ECMP", counts)
	mw.Mode = "failover"
	h[0].State = "down"
	sync()
	route(netlink.RouteGetOptions{}, "198.51.100.1")
	must(probeWAN(mw.WANs[0], time.Second).err)
	must(servers[0].Close())
	if probeWAN(mw.WANs[0], time.Second).err == nil {
		t.Fatal("probe escaped on backup")
	}
	h[1].State = "down"
	sync()
	if _, e = netlink.RouteGet(net.ParseIP("203.0.113.8")); e == nil {
		t.Fatal("no working channel")
	}
	must(probeWAN(mw.WANs[1], time.Second).err)
	h[1].State = "healthy"
	sync()
	route(netlink.RouteGetOptions{}, "198.51.100.1")
	must(installWAN(wanPlan{}))
	p, e = readWANPlan(false)
	must(e)
	if len(p.rules)+len(p.routes) != 0 {
		t.Fatal("cleanup failed")
	}
	t.Log("failover, recovery and cleanup OK")
	for i, w := range mw.WANs {
		c.Interfaces[i].Type = "physical"
		c.Interfaces[i].Up = true
		c.Interfaces[i].MTU = 1500
		c.Routes = append(c.Routes, netconfig.Route{Interface: w.Interface, Gateway: w.Gateway, Metric: w.Metric, Destination: "0.0.0.0/0"})
	}
	must(netconfig.Validate(c))
	m, _, _ := testManager(t)
	m.SetNetworkBackend(&fakeNetwork{current: netconfig.Empty()})
	now := time.Now()
	m.now = func() time.Time { return now }
	_, e = m.NetworkApply(NetworkRequest{ID: "wan-test-apply", TimeoutSeconds: 30, Revision: 3, Config: c})
	must(e)
	wait := func() {
		until := time.Now().Add(2 * time.Second)
		for m.wanRuntime.results != nil {
			must(m.Tick())
			time.Sleep(time.Millisecond)
			if time.Now().After(until) {
				t.Fatal("no sample")
			}
		}
	}
	wait()
	if m.wanStatus[0].State != "down" || !m.wanStatus[1].Active || len(m.wanEvents) != 1 {
		t.Fatal(m.wanStatus)
	}
	route(netlink.RouteGetOptions{}, "198.51.100.1")
	must(netns.Set(primary))
	srv, e := net.Listen("tcp4", "203.0.113.8:8080")
	must(netns.Set(base))
	must(e)
	defer srv.Close()
	for i := 1; i <= 2; i++ {
		now = now.Add(6 * time.Second)
		must(m.Tick())
		wait()
		if m.wanStatus[0].Active != (i == 2) {
			t.Fatal("failback threshold", m.wanStatus)
		}
	}
	route(netlink.RouteGetOptions{}, "192.0.2.1")
	if len(m.wanEvents) != 2 || m.wanEvents[1].Kind != "recovered" {
		t.Fatal(m.wanEvents)
	}
	t.Log("primary recovered after two successful probes")
	now = now.Add(31 * time.Second)
	must(m.Tick())
	p, e = readWANPlan(false)
	must(e)
	if len(p.rules)+len(p.routes)+len(m.wanStatus) != 0 {
		t.Fatal("timeout left stale WAN policy")
	}
	t.Log("automatic failover, notification and confirmation timeout OK")
	up("wan0", "2001:db8:1::2/64")
	up("wan1", "2001:db8:2::2/64")
	time.Sleep(2200 * time.Millisecond)
	mw.WANs = []netconfig.WAN{
		{Interface: "wan0", Gateway: "2001:db8:1::1", Metric: 100, Weight: 1},
		{Interface: "wan1", Gateway: "2001:db8:2::1", Metric: 101, Weight: 1},
	}
	mw.Policies = nil
	mw.Groups = nil
	mw.Mode = "balance"
	h = make([]wanHealth, 2)
	sync()
	h[0].State = "down"
	sync()
	routes, e := netlink.RouteGet(net.ParseIP("2001:db8:3::1"))
	must(e)
	if len(routes) != 1 || routes[0].Gw.String() != "2001:db8:2::1" {
		t.Fatal(routes)
	}
	h[1].State = "down"
	sync()
	h[0].State = "healthy"
	sync()
	must(installWAN(wanPlan{}))
	t.Log("IPv6 ECMP and failover OK")
	foreign := netlink.NewRule()
	foreign.Family = netlink.FAMILY_V4
	foreign.Priority = wanPref + 400
	foreign.Table = 100
	must(netlink.RuleAdd(foreign))
	if preflightWAN() == nil {
		t.Fatal("foreign rule ignored")
	}
	must(installWAN(wanPlan{}))
	must(netlink.RuleDel(foreign))
	t.Log("foreign rule preserved")
}

func TestDynamicNextHop(t *testing.T) {
	bgp := netlink.Route{Protocol: 186, Type: 1, Gw: net.ParseIP("192.0.2.8")}
	for _, ppp := range []bool{false, true} {
		if _, ok := dynamicNextHop([]netlink.Route{bgp}, ppp); ok {
			t.Fatal("BGP default accepted")
		}
	}
	dhcp := netlink.Route{Protocol: 16, Type: 1, Gw: net.ParseIP("192.0.2.1"), Priority: 100}
	if gw, ok := dynamicNextHop([]netlink.Route{bgp, dhcp}, false); !ok || gw != "192.0.2.1" {
		t.Fatal(gw, ok)
	}
	if gw, ok := dynamicNextHop([]netlink.Route{{Protocol: 3, Type: 1}}, true); !ok || gw != "" {
		t.Fatal(gw, ok)
	}
}

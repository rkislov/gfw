package agent

import (
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/xdpguard"
	"strings"
	"testing"
)

func TestPathContext(t *testing.T) {
	c := xdpguard.Config{Match: "both", Feed: &feed.Filter{Values: []string{"2001:db8::/32"}, Exceptions: []string{"2001:db8::1/128"}}}
	p := policy.Probe{Incoming: "lan", Outgoing: "wan", Source: "2001:db8::1", Destination: "2001:db8::2"}
	if !strings.Contains(xdpMatch(c, p), "Feed") {
		t.Fatal("destination")
	}
	c.Match = "source"
	if xdpMatch(c, p) != "" {
		t.Fatal("exception")
	}
	c.Block = []string{"2001:db8::1/128"}
	if !strings.Contains(xdpMatch(c, p), "Ручная") {
		t.Fatal("manual")
	}
	m := new(Manager)
	m.j.NetworkConfirmed = &netconfig.Config{QoS: &netconfig.QoSConfig{Interfaces: []netconfig.QoSInterface{{Name: "wan", Classes: []netconfig.QoSClass{{Name: "Video", L7Tag: 42}}}}}}
	if !strings.Contains(m.packetPath(PathProbe{p, 42}).Queue, "Video") || strings.Contains(m.packetPath(PathProbe{p, 41}).Queue, "Video") {
		t.Fatal("class")
	}
}

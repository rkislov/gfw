package dataplane

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/policy"
)

func transit() Config {
	c := sample()
	c.Policy.Zones[0].Interfaces = []string{"fast0"}
	c.Policy.Zones[1].Interfaces = []string{"fast1"}
	c.Policy.Rules = []policy.Rule{{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", SourceZone: "lan", DestinationZone: "wan", DestinationPort: 443, Action: "accept", LogMode: "off"}}
	return c
}
func TestCompile(t *testing.T) {
	c := transit()
	c.Policy.NAT = []policy.NAT{{ID: "nat1", Name: "Outbound", Enabled: true, Type: "masquerade", SourceZone: "lan", DestinationZone: "wan", Protocol: "any"}}
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if s := p.String(); !strings.Contains(s, "proto 6 dport 443, deny") || !strings.Contains(s, "nat44 add interface address gfw1") || strings.Index(s, "set interface state") < strings.LastIndex(s, "set acl-plugin") {
		t.Fatal(s)
	}
	c.Policy.NAT[0].Source = "192.0.2.0/24"
	if _, e = Compile(c); e == nil {
		t.Fatal("partial NAT")
	}
	c = transit()
	c.Policy.Rules[0].LogMode = ""
	if _, e = Compile(c); e == nil {
		t.Fatal("NFLOG lost")
	}
	c = transit()
	c.Policy.Rules[0].DestinationZone = "lan"
	if _, e = Compile(c); e == nil {
		t.Fatal("wrong zone")
	}
}
func TestMirrorFeed(t *testing.T) {
	c := transit()
	c.Mirror = true
	c.Policy.SecurityFeed = &feed.Filter{SHA256: strings.Repeat("a", 64), Values: []string{"203.0.113.0/24"}, Exceptions: []string{"203.0.113.0/25"}}
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if s := p.String(); !strings.Contains(s, "destination host-fastmon both") || !strings.Contains(s, "deny src 203.0.113.128/25") || strings.Contains(s, "203.0.113.0/24") {
		t.Fatal(s)
	}
}

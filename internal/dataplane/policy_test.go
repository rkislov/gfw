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

func TestGroupACL(t *testing.T) {
	c := transit()
	fw := &c.Policy
	fw.AddressGroups = []policy.AddressGroup{{ID: "a", Name: "Clients", Family: "ipv4", Networks: []string{"192.0.2.1/32", "192.0.2.2/32"}}}
	fw.ServiceGroups = []policy.ServiceGroup{{ID: "s", Name: "DNS", Protocol: "tcp_udp", Ports: []string{"53-54", "54"}}}
	r := fw.Rules[0]
	r.Protocol, r.DestinationPort, r.Service, r.SourceGroup = "any", 0, "s", "a"
	block := fw.Rules[0]
	block.ID, block.Action, block.DestinationPort = "block", "drop", 53
	fw.Rules = []policy.Rule{block, r}
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	s := p.String()
	if strings.Count(s, "permit+reflect src") != 8 || !strings.Contains(s, "192.0.2.2/32 dst 0.0.0.0/0 proto 17 dport 54") || strings.Index(s, "dport 53") > strings.Index(s, "permit+reflect") {
		t.Fatal(s)
	}
	fw.ServiceGroups[0].Ports = []string{"1-65535"}
	if x, err := Compile(c); err == nil || len(x.Commands) > 0 {
		t.Fatal("partial plan")
	}
	fw.ServiceGroups[0].Ports = []string{"53"}
	fw.AddressGroups[0].Sources = []policy.AddressSource{{}}
	if _, err := fw.StaticTransit(128); err == nil {
		t.Fatal("dynamic address group accepted")
	}
}

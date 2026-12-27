package netconfig

import (
	"testing"

	"github.com/rkislov/gfw/internal/routing"
)

func TestRouteOwnership(t *testing.T) {
	for _, proto := range []string{"bgp", "186", "isis", "187", "ospf", "188", "189", "rip", "zebra", "11"} {
		if !routingProtocol(proto) {
			t.Fatalf("unprotected %s", proto)
		}
	}
	for _, proto := range []string{"245", "static", "242", "unsupported"} {
		if routingProtocol(proto) {
			t.Fatalf("incorrectly attributed %s", proto)
		}
	}
}

func TestRoutingStatus(t *testing.T) {
	var s RoutingStatus
	if e := s.bgp([]byte(`{"ipv4Unicast":{"peers":{"192.0.2.1":{"state":"Established","pfxRcd":12,"pfxSnt":8}}},"ipv6Unicast":{"peers":{"2001:db8::1":{"state":"Active","pfxRcd":99}}}}`)); e != nil || s.Peers != 2 || s.Up != 1 || s.Received != 12 || s.Sent != 8 {
		t.Fatal(s, e)
	}
	a := Advanced{FRR: &routing.Config{Enabled: true, RouterID: "192.0.2.1", ASN: 65001, MasterOnly: true, Networks: []string{"192.0.2.0/24"}}, VRRP: &VRRP{Interface: "eth1", VIP: "192.0.2.254"}}
	b := a.clone()
	b.FRR.Networks[0] = "198.51.100.0/24"
	d := a.routingDaemon()
	if a.FRR.Networks[0] == b.FRR.Networks[0] || len(d.args) != 3 || d.args[0] != "eth1" || d.args[1] != "192.0.2.254" || d.args[2] != "bgpd" {
		t.Fatal(d)
	}
}

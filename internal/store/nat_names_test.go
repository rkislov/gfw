package store

import (
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
	"testing"
)

func TestNATNamesByRevision(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := policy.Default()
	c.Zones = []policy.Zone{{ID: "lan", Name: "LAN", Kind: "lan", Interfaces: []string{"lan0"}}, {ID: "wan", Name: "WAN", Kind: "wan", Interfaces: []string{"wan0"}}}
	c.NAT = []policy.NAT{{ID: "wanip", Name: "В интернет", Type: "masquerade", Enabled: true, SourceZone: "lan", DestinationZone: "wan", Protocol: "any"}}
	if _, err = s.Save(t.Context(), 1, c); err != nil {
		t.Fatal(err)
	}
	c.NAT[0].Name = "Офис"
	if _, err = s.Save(t.Context(), 2, c); err != nil {
		t.Fatal(err)
	}
	events := []traffic.Event{{Revision: 1, Rule: "@nat-wanip"}, {Revision: 2, Rule: "@nat-wanip"}, {Revision: 3, Rule: "@nat-wanip"}, {Revision: 3, Rule: "wanip"}}
	if err = s.NATNames(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"", "В интернет", "Офис", ""} {
		if events[i].RuleName != want {
			t.Fatal(events)
		}
	}
}

package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
)

func TestInvertedRuleInspection(t *testing.T) {
	for _, tc := range []struct{ family, addr, excluded, other, network, inside, outside string }{
		{"ipv4", "ip", "192.0.2.1/32", "192.0.2.2", "198.51.100.0/24", "198.51.100.1", "203.0.113.1"},
		{"ipv6", "ip6", "2001:db8::1/128", "2001:db8::2", "2001:db8:1::/64", "2001:db8:1::1", "2001:db8:2::1"},
	} {
		c := Default()
		c.Zones[0].Interfaces = []string{"lan0"}
		c.AddressGroups = []AddressGroup{{ID: "excluded", Name: "group", Family: tc.family, Networks: []string{tc.network}}}
		r := Rule{ID: "web", Name: "web", Enabled: true, Chain: "forward", Action: "accept", Family: tc.family, SourceZone: "lan", Protocol: "tcp", Source: tc.excluded, SourceInvert: true, DestinationGroup: "excluded", DestinationInvert: true, Inspection: &inspection.Profile{Signatures: "alert", Files: "drop"}}
		c.Rules = []Rule{r}
		nft, err := CompileManaged(c, Safety{LANInterface: "lan0", ManagementPort: 8443})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{tc.addr + " saddr != " + tc.excluded, tc.addr + " daddr != @", "gfw:inspection-reply-10", "gfw:anti-lockout"} {
			if !strings.Contains(nft, s) {
				t.Errorf("missing %s", s)
			}
		}
		for _, p := range []struct{ src, dst, in, want string }{
			{tc.other, tc.outside, "lan0", "accept"},
			{strings.Split(tc.excluded, "/")[0], tc.outside, "lan0", "drop"},
			{tc.other, tc.inside, "lan0", "drop"},
			{tc.other, tc.outside, "wan0", "drop"},
		} {
			result, err := Diagnose(c, nil, Probe{Direction: "forward", Source: p.src, Destination: p.dst, Incoming: p.in, Outgoing: "wan1", Protocol: "tcp", SourcePort: 40000, DestinationPort: 80})
			if err != nil || result.Action != p.want || strings.Contains(result.Reason, "NFQUEUE 43110") != (p.want == "accept") {
				t.Errorf("%+v => %+v %v", p, result, err)
			}
		}
		if !strings.HasPrefix(scheduleTag("0x4746010203040506", r), "0x475a") || scheduleTag("0x4746010203040506", r) == scheduleTag("0x4746010203040507", r) {
			t.Error("wrong generation")
		}
	}
}
func TestRejectInvalidRuleSelectors(t *testing.T) {
	c := Default()
	base := Rule{ID: "web", Name: "web", Enabled: true, Chain: "forward", Action: "accept", Family: "ipv4", Protocol: "tcp", Inspection: &inspection.Profile{Signatures: "alert", Files: "drop"}}
	for _, change := range []func(*Rule){
		func(r *Rule) { r.SourceInvert = true }, func(r *Rule) { r.DestinationInvert = true },
		func(r *Rule) { r.SourceInvert = true; r.Source = "0.0.0.0/0" },
		func(r *Rule) { r.Chain = "input" }, func(r *Rule) { r.Action = "drop" }, func(r *Rule) { r.Protocol = "udp" }, func(r *Rule) { r.FastPath = true },
		func(r *Rule) { r.Inspection = &inspection.Profile{Signatures: "invalid", Files: "off"} },
	} {
		c.Rules = []Rule{base}
		change(&c.Rules[0])
		if Validate(c) == nil {
			t.Errorf("accepted %+v", c.Rules[0])
		}
	}
	c.Rules = []Rule{base}
	c.Stateful = false
	if Validate(c) == nil {
		t.Error("stateless inspection")
	}
	c.Rules[0].Inspection = nil
	c.Rules[0].Enabled = false
	c.Rules[0].DestinationInvert = true
	if !c.RequiresRuleV20() {
		t.Error("older agents could misread a disabled rule")
	}
}
func TestNegatedAddressRelations(t *testing.T) {
	for _, tc := range []struct {
		a, b                     string
		na, nb, covers, overlaps bool
	}{
		{"10.0.0.0/8", "10.2.0.0/16", true, false, false, false},
		{"10.0.0.0/8", "192.0.2.0/24", true, false, true, true},
		{"10.0.0.0/8", "10.2.0.0/16", false, true, false, true},
		{"10.2.0.0/16", "10.0.0.0/8", true, true, true, true},
		{"0.0.0.0/1", "128.0.0.0/1", true, true, false, false},
		{"0.0.0.0/1", "128.0.0.0/1", false, true, true, true},
	} {
		a, b := addressRelation(netip.MustParsePrefix(tc.a), netip.MustParsePrefix(tc.b), "", "", tc.na, tc.nb)
		if a != tc.covers || b != tc.overlaps {
			t.Error(tc, a, b)
		}
	}
	for _, inv := range []bool{false, true} {
		a, b := addressRelation(netip.Prefix{}, netip.Prefix{}, "group", "group", true, inv)
		if a != inv || b != inv {
			t.Error(inv, a, b)
		}
	}
}

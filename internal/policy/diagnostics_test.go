package policy

import "testing"

func TestDiagnosisOrderAndSafety(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	deny := Rule{ID: "deny", Name: "deny all", Enabled: true, Chain: "forward", Family: "any", Protocol: "any", Action: "drop"}
	allow := Rule{ID: "https", Name: "HTTPS", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", DestinationPort: 443, Action: "accept"}
	c.Rules = []Rule{deny, allow}
	p := Probe{Direction: "forward", Source: "192.168.1.10", Destination: "203.0.113.10", Protocol: "tcp", SourcePort: 50000, DestinationPort: 443, Incoming: "lan0", Outgoing: "wan0"}
	result, err := Diagnose(c, nil, p)
	if err != nil || result.RuleID != "deny" || len(result.Shadows) != 1 || result.Shadows[0].RuleID != "https" {
		t.Fatalf("%+v %v", result, err)
	}
	c.Rules[0].Enabled = false
	result, err = Diagnose(c, nil, p)
	if err != nil || result.RuleID != "https" || len(result.Shadows) != 0 {
		t.Fatalf("%+v %v", result, err)
	}
	c.Rules = []Rule{{ID: "deny", Name: "deny input", Enabled: true, Chain: "input", Family: "any", Protocol: "any", Action: "drop"}}
	p.Direction = "input"
	p.DestinationPort = 8443
	result, err = Diagnose(c, &Safety{LANInterface: "lan0", ManagementPort: 8443}, p)
	if err != nil || result.RuleID != "@anti-lockout" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestDiagnosisDNATBeforeUserRules(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	c.NAT = []NAT{{ID: "web", Name: "web", Type: "dnat", Enabled: true, SourceZone: "wan", DestinationZone: "lan", Protocol: "tcp", Destination: "203.0.113.10/32", DestinationPort: 8080, TranslatedAddress: "192.168.1.10", TranslatedPort: 80, AllowForward: true}}
	p := Probe{Direction: "forward", Source: "198.51.100.2", Destination: "203.0.113.10", Protocol: "tcp", SourcePort: 50000, DestinationPort: 8080, Incoming: "wan0", Outgoing: "lan0"}
	result, err := Diagnose(c, nil, p)
	if err != nil || result.RuleID != "@nat-web" || len(result.Steps) != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	c.Rules = []Rule{{ID: "block", Name: "block translated", Enabled: true, Chain: "forward", Family: "ipv4", Destination: "192.168.1.10/32", Protocol: "tcp", DestinationPort: 80, Action: "drop"}}
	result, err = Diagnose(c, nil, p)
	if err != nil || result.RuleID != "block" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestReviewAndSourceNAT(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	c.ServiceGroups = []ServiceGroup{{ID: "unused", Name: "Web", Protocol: "tcp", Ports: []string{"80"}}}
	a := Rule{ID: "first", Name: "first", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Source: "192.168.0.0/24", Action: "accept"}
	b, d, e := a, a, a
	b.ID = "duplicate"
	d.ID = "deny"
	d.Action = "drop"
	d.Source = "192.168.0.0/25"
	e.ID = "wide"
	e.Source = ""
	e.DestinationPort = 443
	c.Rules = []Rule{a, b, d, e}
	c.NAT = []NAT{{ID: "change", Name: "change", Type: "snat", SourceZone: "lan", DestinationZone: "wan", Protocol: "any", Enabled: true, TranslatedAddress: "203.0.113.1"}}
	result := Analyze(c)
	if len(result.Findings) != 4 {
		t.Fatal(result)
	}
	for i, k := range []string{"service", "duplicate", "shadow", "overlap"} {
		if result.Findings[i].Kind != k {
			t.Fatal(result)
		}
	}
	p := Probe{"forward", "192.168.0.1", "198.51.100.10", "tcp", 12345, 443, "lan0", "wan0"}
	got, err := Diagnose(c, nil, p)
	if err != nil || len(got.Steps) != 1 || got.Steps[0] != "NAT «change» · 203.0.113.1" {
		t.Fatal(got, err)
	}
	c.Rules[0].Action = "drop"
	if got, err = Diagnose(c, nil, p); err != nil || len(got.Steps) != 0 {
		t.Fatal(got, err)
	}
}

func TestProbeRoutingProtocols(t *testing.T) {
	for _, proto := range []string{"vrrp", "ospf"} {
		c := Default()
		c.Rules = []Rule{{ID: "routing", Name: "routing", Enabled: true, Chain: "input", Family: "ipv4", Protocol: proto, Action: "accept"}}
		p := Probe{Direction: "input", Incoming: "lan0", Source: "192.0.2.1", Destination: "192.0.2.2", Protocol: proto}
		if d, e := Diagnose(c, nil, p); e != nil || d.RuleID != "routing" {
			t.Fatalf("%s: %+v %v", proto, d, e)
		}
	}
}

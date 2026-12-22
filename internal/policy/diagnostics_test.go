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

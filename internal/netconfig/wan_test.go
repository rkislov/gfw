package netconfig

import "testing"

func TestGatewayPolicies(t *testing.T) {
	c := topology()
	c.MultiWAN = &MultiWAN{Enabled: true, Mode: "failover", IntervalSeconds: 5, TimeoutMillis: 1000, FailureCount: 2, RecoveryCount: 3,
		WANs:     []WAN{{Interface: "br100", Gateway: "192.0.2.254", Metric: 100, Weight: 1, Targets: []string{"203.0.113.2:443"}}},
		Groups:   []GatewayGroup{{Name: "Office", Family: 4, Members: []GatewayMember{{Interface: "br100", Tier: 1}}}},
		Policies: []WANPolicy{{Interface: "lan0", Group: "Office", Source: "10.0.0.0/8", Protocol: "tcp", Port: 443}},
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	for i, mutate := range []func(*MultiWAN){
		func(m *MultiWAN) { m.Policies[0].Source = "10.0.0.1/8" },
		func(m *MultiWAN) { m.Policies[0].Destination = "::/0" },
		func(m *MultiWAN) { m.Policies[0].Group = "absent" },
		func(m *MultiWAN) { m.Policies[0].Protocol = "any" },
		func(m *MultiWAN) { m.Policies[0].Interface = "br100" },
		func(m *MultiWAN) { m.Groups[0].Members[0].Tier = 9 },
		func(m *MultiWAN) { m.Groups[0].Family = 6 },
		func(m *MultiWAN) { m.WANs[0].Targets[0] = "192.0.2.1:443" },
		func(m *MultiWAN) { m.WANs[0].MaxLatency = 1001 },
	} {
		copy := Canonical(c)
		mutate(copy.MultiWAN)
		if Validate(copy) == nil {
			t.Fatalf("invalid policy %d accepted", i)
		}
		if Validate(c) != nil {
			t.Fatal("aliased configuration")
		}
	}
}

func TestDynamicWAN(t *testing.T) {
	c := topology()
	c.Interfaces = append(c.Interfaces, Link{Name: "eth3", Type: "physical", Up: true, MTU: 1500, Addresses: []string{}, Members: []string{}})
	c.Uplink = &Uplink{Mode: "dhcp", Interface: "eth3", Metric: 200}
	c.MultiWAN = &MultiWAN{Enabled: true, Mode: "failover", IntervalSeconds: 5, TimeoutMillis: 500, FailureCount: 1, RecoveryCount: 1, WANs: []WAN{
		{Interface: "br100", Gateway: "192.0.2.254", Metric: 100, Weight: 1, Targets: []string{"203.0.113.1:443"}},
		{Interface: "eth3", Gateway: "auto", Metric: 200, Weight: 1, Targets: []string{"203.0.113.2:443"}},
	}}
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	c.Uplink.Mode = "pppoe"
	c.Uplink.User = "test"
	if Validate(c) == nil {
		t.Fatal("physical interface used instead of PPP")
	}
	c.MultiWAN.WANs[1].Interface = PPPName
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	c.MultiWAN.WANs[1].Metric = 300
	if Validate(c) == nil {
		t.Fatal("mismatched metric")
	}
}

func TestSDWANConfig(t *testing.T) {
	c := Config{MultiWAN: &MultiWAN{TimeoutMillis: 1000, WANs: []WAN{{Interface: "a"}, {Interface: "b"}}, Groups: []GatewayGroup{{Name: "sla", Family: 4, Members: []GatewayMember{{"a", 1}, {"b", 1}}, SDWAN: &SDWAN{Strategy: "latency", MarginMS: 5}}}}}
	if err := c.MultiWAN.validatePolicy(); err != nil || !c.MultiWAN.UsesSDWAN() {
		t.Fatal(err)
	}
	for _, bad := range []SDWAN{{}, {Strategy: "balance", MarginMS: 1}, {Strategy: "latency", JitterMS: -1}, {Strategy: "latency", Loss: 101}, {Strategy: "latency", LatencyMS: 1001}} {
		cp := Canonical(c)
		*cp.MultiWAN.Groups[0].SDWAN = bad
		if cp.MultiWAN.validatePolicy() == nil || c.MultiWAN.validatePolicy() != nil {
			t.Fatal(bad)
		}
	}
}

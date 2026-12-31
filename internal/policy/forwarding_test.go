package policy

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestGatewayCompile(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	r := Rule{ID: "byport", Name: "Web", Protocol: "tcp", DestinationPort: 443, Enabled: true, Family: "ipv4", Chain: "forward", Action: "accept", SourceZone: "lan", Gateway: "group:B"}
	earlier := r
	earlier.ID = "skip"
	earlier.Name = "Exception"
	earlier.Gateway = ""
	earlier.Destination = "192.0.2.0/24"
	earlier.DestinationZone = "wan"
	c.Zones[1].Interfaces = []string{"wan0"}
	ospf := Rule{ID: "ospf", Name: "OSPF", Protocol: "ospf", Enabled: true, Family: "ipv4", Chain: "input", Action: "accept", SourceZone: "lan"}
	c.Rules = []Rule{earlier, r, ospf}
	text, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(text, "meta l4proto 89") || !strings.Contains(text, "meta mark set 0x47") || !strings.Contains(text, "fib daddr . mark oifname") || strings.Index(text, "192.0.2.0/24") > strings.Index(text, "meta mark set") {
		t.Fatal(text)
	}
	if path := os.Getenv("GFW_ROUTE_TEST_FILE"); path != "" {
		if e = os.WriteFile(path, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, f := range []func(*Rule){func(r *Rule) { r.Chain = "input" },
		func(r *Rule) { r.Action = "drop" },
		func(r *Rule) { r.SourceZone = "wan" },
		func(r *Rule) { r.DestinationZone = "lan" }} {
		bad := r
		f(&bad)
		c.Rules = []Rule{bad}
		if Validate(c) == nil {
			t.Fatal("unsafe gateway")
		}
	}
}

func TestRouteSelectionOnlyCombinesIdenticalPortPredicates(t *testing.T) {
	c := Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	for i := range 32 {
		id := fmt.Sprintf("port%d", i)
		r := Rule{ID: id, Name: id, Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Action: "drop", SourceZone: "lan", DestinationZone: "wan", Destination: "198.51.100.2/32", DestinationPort: 60000 + i, LogRequired: true}
		if i >= 16 {
			r.DestinationInvert = true
		}
		c.Rules = append(c.Rules, r)
	}
	gw := c.Rules[0]
	gw.ID, gw.Name, gw.Action, gw.DestinationZone, gw.Gateway = "next", "next", "accept", "", "group:lab"
	gw.DestinationPort = 60032
	c.Rules = append(c.Rules, gw)
	fw, e := CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 1)
	if e != nil {
		t.Fatal(e)
	}
	_, selection, ok := strings.Cut(fw, "chain route_select {")
	if !ok {
		t.Fatal("missing route selection")
	}
	selection, _, _ = strings.Cut(selection, "\n  }")
	if strings.Count(selection, "fib daddr . mark oifname") != 2 || !strings.Contains(selection, "udp dport 60000-60015 fib") || !strings.Contains(selection, "udp dport 60016-60031 fib") || !strings.Contains(selection, "udp dport 60032 meta mark set") {
		t.Fatal(selection)
	}
	for _, r := range c.Rules {
		if !strings.Contains(fw, "counter name "+RuleCounterName(r.ID)+" ") {
			t.Fatal("missing independent rule counter", r.ID)
		}
	}
	for _, change := range []func(*Rule){
		func(r *Rule) { r.Enabled = false },
		func(r *Rule) { r.Source = "192.0.2.1/32" },
		func(r *Rule) { r.DestinationPort++ },
		func(r *Rule) { r.Protocol = "tcp" },
		func(r *Rule) { r.SourceZone = "" },
		func(r *Rule) { r.Gateway = "wan:test" },
		func(r *Rule) { r.Schedule = &Schedule{} },
		func(r *Rule) { r.Service = "test" },
		func(r *Rule) { r.AccessGroup = "test" },
	} {
		r := c.Rules[3]
		change(&c.Rules[3])
		if end := routePortEnd(c, 0, len(c.Rules)-1); end != 2 {
			t.Fatalf("crossed a predicate boundary: %d", end)
		}
		c.Rules[3] = r
	}
}

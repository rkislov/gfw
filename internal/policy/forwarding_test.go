package policy

import (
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
	for _, f := range []func(*Rule){func(r *Rule) { r.Chain = "input" }, func(r *Rule) { r.Action = "drop" }, func(r *Rule) { r.SourceZone = "wan" }, func(r *Rule) { r.DestinationZone = "lan" }} {
		bad := r
		f(&bad)
		c.Rules = []Rule{bad}
		if Validate(c) == nil {
			t.Fatal("unsafe gateway")
		}
	}
}

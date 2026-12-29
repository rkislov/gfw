package policy

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
)

func TestHTTPSRule(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	r := Rule{ID: "secure", Name: "Web", Enabled: true, Chain: "forward", Action: "accept", Family: "ipv4", SourceZone: "lan", DestinationZone: "wan", Protocol: "tcp", DestinationPort: 443, HTTPS: &inspection.HTTPS{Signatures: "alert", Files: "block", Bypass: []string{"*.example.org"}}}
	c.Rules = []Rule{r}
	safety := Safety{LANInterface: "lan0", ManagementPort: 8443}
	text, err := CompileLogged(c, safety, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"gfw:anti-lockout", "gfw:https-missed:secure", "gfw:1:forward:accept:secure", "redirect to :15443", "gfw:https-direct"} {
		if !strings.Contains(text, part) {
			t.Fatal(part)
		}
	}
	strict := c
	strict.PacketAudit = true
	logged, err := CompileLogged(strict, safety, 77)
	if err != nil || strings.Count(logged, "gfw:77:forward:drop:secure") != 1 || strings.Contains(text, "gfw:1:forward:drop:secure") {
		t.Fatal("missing or duplicate HTTPS fallback drop", err)
	}
	rules := c.HTTPSRules(safety)
	if len(rules) != 1 {
		t.Fatal(rules)
	}
	c.Rules[0].HTTPS = &inspection.HTTPS{Signatures: "block", Files: "off"}
	for label := range c.HTTPSRules(safety) {
		if _, ok := rules[label]; ok {
			t.Fatal("old connection authorized under changed policy")
		}
	}
	for _, change := range []func(*Rule){
		func(r *Rule) { r.SourceZone = "wan" }, func(r *Rule) { r.DestinationZone = "" }, func(r *Rule) { r.Chain = "input" }, func(r *Rule) { r.Action = "drop" }, func(r *Rule) { r.Protocol = "udp" }, func(r *Rule) { r.DestinationPort = 8443 }, func(r *Rule) { r.Family = "any" }, func(r *Rule) { r.Family = "ipv6" }, func(r *Rule) { r.FastPath = true }, func(r *Rule) { r.Inspection = &inspection.Profile{Signatures: "alert", Files: "off"} }, func(r *Rule) { r.HTTPS = &inspection.HTTPS{Signatures: "off", Files: "off"} }, func(r *Rule) { r.HTTPS = &inspection.HTTPS{Signatures: "alert", Files: "off", Bypass: []string{"*"}} },
	} {
		c.Rules[0] = r
		change(&c.Rules[0])
		if Validate(c) == nil {
			t.Fatalf("invalid profile accepted %+v", c.Rules[0])
		}
	}
	c.Rules[0] = r
	c.Rules[0].Enabled = false
	text, err = CompileManaged(c, safety)
	if err != nil || strings.Contains(text, "15443") || strings.Contains(text, "https_select") || c.HasHTTPS() || !c.RequiresRuleV22() {
		t.Fatal("disabled rule", err)
	}
}

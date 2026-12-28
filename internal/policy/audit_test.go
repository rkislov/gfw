package policy

import (
	"github.com/rkislov/gfw/internal/inspection"
	"strings"
	"testing"
)

func TestAuditReplyLabels(t *testing.T) {
	c := Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	a := Rule{ID: "first", Name: "first", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", DestinationPort: 443, Inspection: &inspection.Profile{Signatures: "policy", Files: "drop"}}
	b := a
	b.ID, b.Name, b.DestinationPort = "second", "second", 80
	c.Rules = []Rule{a, b}
	s := Safety{LANInterface: "lan0", ManagementPort: 8443}
	nft, err := CompileLogged(c, s, 123)
	if err != nil {
		t.Fatal(err)
	}
	tag := generation(Canonical(c), &s)
	if ruleTag(c, a, tag) == ruleTag(c, b, tag) {
		t.Fatal("shared label")
	}
	for _, r := range c.Rules {
		label := labelValue(ruleTag(c, r, tag))
		if strings.Count(nft, label) < 2 || !strings.Contains(nft, "gfw:123:forward:reply:"+r.ID) {
			t.Fatal(nft)
		}
	}
	for _, mode := range []string{"off", "start", "session"} {
		c.Rules[0].LogMode = mode
		if Validate(c) == nil {
			t.Fatal(mode)
		}
	}
}

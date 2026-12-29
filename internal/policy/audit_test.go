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

func TestAuditEarlyDrops(t *testing.T) {
	c := Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	c.Quarantine = &Quarantine{Minutes: 15, Severity: 2}
	r := Rule{ID: "limited", Name: "limited", Chain: "forward", Action: "accept", Family: "ipv4", Protocol: "tcp", SourceZone: "lan", AccessGroup: "dev", Enabled: true}
	s := r
	s.ID, s.Name, s.AccessGroup = "calendar", "calendar", ""
	s.Schedule = &Schedule{Timezone: "UTC", StartMinute: 60, EndMinute: 120}
	c.Rules = []Rule{r, s}
	nft, err := CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 77)
	if err != nil {
		t.Fatal(err)
	}
	for label, id := range map[string]string{"portal-expired:limited": "limited", "schedule-expired:calendar": "calendar", "schedule-end:calendar": "calendar", "quarantine": "@quarantine"} {
		hits := 0
		for _, line := range strings.Split(nft, "\n") {
			if strings.Contains(line, "gfw:"+label+"\"") && strings.Contains(line, "gfw:77:forward:drop:"+id+"\"") && strings.Contains(line, "counter drop") {
				hits++
			}
		}
		want := 1
		if label == "quarantine" {
			want = 2
		}
		if hits != want {
			t.Errorf("%s: %d logged drops, want %d", label, hits, want)
		}
	}
}

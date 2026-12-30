package policy

import (
	"fmt"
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

func TestAuditObservationHooks(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.AuditLocal = true
	if Validate(c) == nil {
		t.Fatal("local audit requires packet audit")
	}
	c.AuditLocal = false
	c.AuditTickets = true
	if Validate(c) == nil {
		t.Fatal("tickets require packet audit")
	}
	c.PacketAudit, c.AuditLocal = true, true
	c.Rules = []Rule{{ID: "routed", Name: "routed", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", SourceZone: c.Zones[0].ID, Gateway: "group:lab", Action: "accept"}}
	nft, err := CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 42)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"gfw_audit_forward", "gfw_audit_input", "gfw_audit_output", `iifname != "lo" ct direction original`, `oifname != "lo" ct direction reply`, "gfw:42:input:observed:@local", "gfw:42:output:observed:@local", "meta mark 0x47cb79d5 meta mark set numgen", "meta mark set 0x47cb79d5 return", "priority 6; policy accept"} {
		if !strings.Contains(nft, part) {
			t.Fatal(part, nft)
		}
	}
	atomic := false
	for _, line := range strings.Split(nft, "\n") {
		if strings.Contains(line, "gfw:42:forward:accept:routed") && strings.Contains(line, `accept comment "gfw:routed"`) {
			atomic = true
		}
	}
	if !atomic {
		t.Fatal("separate firewall log and verdict")
	}
	c.AuditTickets, c.AuditLocal = false, false
	nft, err = CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 42)
	if err != nil || strings.Contains(nft, "numgen") || strings.Contains(nft, "@local") {
		t.Fatal(err, nft)
	}
}

func TestAuditPortBlocks(t *testing.T) {
	c := Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	for i := 0; i < 34; i++ {
		id := fmt.Sprintf("rule%d", i)
		c.Rules = append(c.Rules, Rule{ID: id, Name: id, Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", DestinationPort: 4000 + i, Action: "drop"})
	}
	c.Rules[16].Action = "accept"
	c.Rules[33].Enabled = false
	nft, err := CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 1)
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Index(nft, "udp dport 4000-4015 jump audit_ports_0")
	b := strings.Index(nft, "gfw:1:forward:accept:rule16")
	d := strings.Index(nft, "udp dport 4017-4032 jump audit_ports_17")
	if a < 0 || b <= a || d <= b || strings.Contains(nft, ":rule33") || !strings.Contains(nft, "gfw_audit_reinjected") {
		t.Fatalf("jumps %d %d %d", a, b, d)
	}
	c.PacketAudit = false
	if blocks := auditPortBlocks(nil, c, "", nil); len(blocks) > 0 {
		t.Fatal(blocks)
	}
}

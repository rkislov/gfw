package agent

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
)

func TestAuditRuleTransaction(t *testing.T) {
	old := `table inet gfw {
  chain packet_audit {
    type filter hook forward priority -5; policy drop;
    counter queue to 43150
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    udp dport 53 accept
    counter drop
  }
}`
	candidate := strings.Replace(old, "53 accept", "123 accept", 1)
	batch, ok := auditRuleUpdate(old, candidate)
	if !ok || batch != "flush chain inet gfw forward\nadd rule inet gfw forward udp dport 123 accept\nadd rule inet gfw forward counter drop\n" {
		t.Fatal(ok, batch)
	}
	for _, change := range [][2]string{{"priority -5", "priority -7"}, {"43150", "43151"}, {"policy drop", "policy accept"}, {"counter drop", "counter drop; accept"}, {"chain forward", "chain portal_test"}, {"udp dport 53", "udp dport {"}, {"chain forward", "chain bad;name"}} {
		if _, ok := auditRuleUpdate(old, strings.Replace(old, change[0], change[1], 1)); ok {
			t.Errorf("accepted %v", change)
		}
	}
}

func TestAuditCompiledRuleChange(t *testing.T) {
	c := policy.Default()
	c.PacketAudit, c.AuditTickets = true, true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Rules = []policy.Rule{{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", DestinationPort: 443}}
	compile := func(rev int64) string {
		t.Helper()
		raw, err := policy.CompileLogged(c, policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, rev)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	from := compile(1)
	c.Rules[0].DestinationPort = 8443
	to := compile(2)
	change, ok := auditRuleUpdate(from, to)
	if !ok || strings.Contains(change, "packet_audit") || !strings.Contains(change, "8443") || !strings.Contains(change, "gfw:2:forward:") {
		t.Fatalf("cannot stage live revision (%v), edits %.120s", ok, change)
	}
}

func TestAuditRuleCounters(t *testing.T) {
	c := policy.Default()
	c.PacketAudit, c.AuditTickets = true, true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Rules = []policy.Rule{{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", DestinationPort: 443}}
	safety := policy.Safety{LANInterface: "lan0", ManagementPort: 8443}
	from, err := policy.CompileLogged(c, safety, 1)
	if err != nil {
		t.Fatal(err)
	}
	c.Rules = append(c.Rules, policy.Rule{ID: "http", Name: "HTTP", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "drop", DestinationPort: 80})
	to, err := policy.CompileLogged(c, safety, 2)
	if err != nil {
		t.Fatal(err)
	}
	id := policy.RuleCounterName("http") + "\n"
	update, ok := auditRuleUpdate(from, to)
	if !ok || !strings.HasPrefix(update, "add counter inet gfw "+id) || strings.Contains(update, "packet_audit") {
		t.Fatalf("add counter: %v %.140s", ok, update)
	}
	reverse, ok := auditRuleUpdate(to, from)
	if !ok || !strings.HasSuffix(reverse, "delete counter inet gfw "+id) || strings.Contains(reverse, "packet_audit") {
		t.Fatalf("remove counter: %v %.140s", ok, reverse)
	}
}

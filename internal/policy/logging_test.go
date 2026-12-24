package policy

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
)

func TestRuleLogging(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	r := Rule{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Protocol: "tcp", Family: "ipv4", Action: "accept", Inspection: &inspection.Profile{Signatures: "alert", Files: "drop"}}
	for _, mode := range []string{"", "start", "session", "off"} {
		r.LogMode = mode
		c.Rules = []Rule{r}
		nft, err := CompileLogged(c, Safety{LANInterface: "lan0", ManagementPort: 8443}, 42)
		if err != nil {
			t.Fatal(err)
		}
		logged := false
		for _, line := range strings.Split(nft, "\n") {
			if !strings.Contains(line, `:web" group`) {
				continue
			}
			logged = true
			if strings.Contains(line, "ct state new ct label &") != (mode == "start" || mode == "session") || strings.Contains(line, ":session:") != (mode == "session") {
				t.Fatal(mode, line)
			}
		}
		if logged != (mode != "off") || c.RequiresRuleV21() != (mode != "") || !strings.Contains(nft, "gfw:anti-lockout") || !strings.Contains(nft, "gfw:inspection-reply-10") || !strings.Contains(nft, RuleCounterName("web")+" accept") {
			t.Fatal(mode, nft)
		}
	}
	r.LogMode = "start"
	r.Inspection = nil
	for _, change := range []func(*Rule){func(r *Rule) { r.LogMode = "other" }, func(r *Rule) { r.LogRequired = true }, func(r *Rule) { r.FastPath = true }, func(r *Rule) { r.Action = "drop" }} {
		c.Rules = []Rule{r}
		change(&c.Rules[0])
		if Validate(c) == nil {
			t.Fatal(c.Rules)
		}
	}
}

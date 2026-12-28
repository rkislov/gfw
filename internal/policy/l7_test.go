package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
)

func TestL7ScheduleAndGeneration(t *testing.T) {
	c := Default()
	safe := Safety{LANInterface: "eth1", ManagementPort: 8443}
	c.Rules = []Rule{{Name: "Приложения", ID: "test", Chain: "forward", Action: "accept", Protocol: "tcp", Family: "ipv4", Enabled: true, Schedule: &Schedule{Timezone: "UTC", StartMinute: 60, EndMinute: 120}, L7: &l7.Policy{Unknown: "log"}}}
	cfg, e := CompileManaged(c, safe)
	if e != nil {
		t.Fatal(e)
	}
	set := c.L7Bindings(safe, 2)
	if len(set) != 1 || !strings.Contains(cfg, "gfw:schedule-expired:test") || !strings.Contains(cfg, "queue num 43200 comment") || strings.Contains(cfg, "queue num 43200 bypass") {
		t.Fatal(cfg)
	}
	for label, b := range set {
		if b.Revision != 2 || b.ID != "test" || !strings.Contains(cfg, labelValue(fmt.Sprintf("0x%016x", label))) {
			t.Fatal(label, b)
		}
		c.Rules[0].L7.Unknown = "drop"
		if _, ok := c.L7Bindings(safe, 3)[label]; ok {
			t.Fatal("reused old decision")
		}
	}
	c.Rules[0].Chain = "input"
	if Validate(c) == nil {
		t.Fatal("local management must not be queued")
	}
}

func TestSDWANLearning(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6"} {
		c := Default()
		c.Zones[0].Interfaces = []string{"lan0"}
		r := Rule{ID: "route", Name: "Traffic", Enabled: true, Family: family, Protocol: "tcp", SourceZone: "lan", Action: "accept", Chain: "forward", Gateway: "group:video", L7: &l7.Policy{Unknown: "log", Groups: []l7.Group{{Name: "video", Apps: []string{"YouTube"}, Action: "log", SDWAN: true}}}}
		c.Rules = []Rule{r}
		nft, err := Compile(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{"ct status & confirmed != confirmed", "update @sdwan_", "ct direction reply return", "ct mark set 0x47", "meta mark set ct mark", family + "_addr . " + family + "_addr", "queue num 43200", "type filter hook postrouting priority 90"} {
			if !strings.Contains(nft, part) {
				t.Fatal(part)
			}
		}
		for _, g := range []string{"", "wan:wan0"} {
			c.Rules[0].Gateway = g
			if Validate(c) == nil {
				t.Fatal("accepted gateway", g)
			}
		}
		c.Rules[0] = r
		c.Rules[0].L7.Groups[0].Action = "drop"
		if Validate(c) == nil {
			t.Fatal("learned blocked application")
		}
	}
}

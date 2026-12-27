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

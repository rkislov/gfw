package policy

import (
	"github.com/rkislov/gfw/internal/l7"
	"strings"
	"testing"
)

func TestPortalAndApplication(t *testing.T) {
	c := Default()
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Rules = []Rule{{ID: "web", Name: "Web", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", SourceZone: c.Zones[0].ID, AccessGroup: "dev", L7: &l7.Policy{Unknown: "drop", Groups: []l7.Group{
		{Name: "video", Apps: []string{"YouTube"}, QoS: 42, Action: "log"},
		{Name: "shell", Apps: []string{"SSH"}, Action: "drop"},
	}}}}
	p := Probe{"forward", "192.0.2.2", "203.0.113.1", "tcp", 12345, 443, "lan0", "wan0"}
	for _, tc := range []struct{ group, app, result, note string }{{"", "", "unknown", "группу"}, {"dev", "YouTube", "accept", "QoS 42"}, {"guest", "YouTube", "drop", "умолчанию"}, {"dev", "SSH", "drop", "shell"}, {"dev", "Unknown", "drop", "nDPI"}} {
		got, err := DiagnoseWith(c, nil, p, Scenario{AccessGroup: tc.group, Application: tc.app})
		if err != nil || got.Action != tc.result || !strings.Contains(got.Reason, tc.note) {
			t.Fatal(tc, got, err)
		}
	}
	c.Rules[0].SourceZone = ""
	if Validate(c) == nil {
		t.Fatal("unrestricted portal")
	}
}

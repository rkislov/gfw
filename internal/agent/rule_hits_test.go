package agent

import (
	"encoding/json"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

func TestHitsMissingDisabledAndZero(t *testing.T) {
	c := &policy.Config{Rules: []policy.Rule{{ID: "missing", Enabled: true}, {ID: "disabled"}, {ID: "never", Enabled: true}, {ID: "used", Enabled: true}}}
	hits := collectRuleHits(c, map[string]namedCounter{
		policy.RuleCounterName("never"):    {},
		policy.RuleCounterName("used"):     {Packets: 1, Bytes: math.MaxUint64},
		policy.RuleCounterName("disabled"): {Packets: 11},
		"gfw_traffic_logged":               {Packets: 1234},
	})
	if v, ok := hits["never"]; !ok || v.Packets != 0 || len(hits) != 2 {
		t.Fatal(hits)
	}
	raw, err := json.Marshal(hits)
	if err != nil || !strings.Contains(string(raw), `"bytes":"18446744073709551615"`) {
		t.Fatal(string(raw), err)
	}
}

func TestRuleHitsUnavailableDuringRollback(t *testing.T) {
	m, b, _ := testManager(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	hitStatus := func(manager *Manager) int {
		w := httptest.NewRecorder()
		manager.ruleHits(w, httptest.NewRequest("GET", "/v1/firewall/hits", nil))
		return w.Code
	}
	if hitStatus(nil) != 503 || hitStatus(m) != 200 {
		t.Fatal("incorrect initial status")
	}
	initial := req("original-01")
	initial.Config.Rules = []policy.Rule{{ID: "deny", Enabled: true, Name: "Deny", Chain: "input", Family: "any", Protocol: "any", Action: "drop", Groups: []string{"Office"}, Separator: "LAN"}}
	if _, err := m.Apply(initial); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(initial.ID); err != nil {
		t.Fatal(err)
	}
	baseline := b.live
	if hitStatus(m) != 503 {
		t.Fatal("missing nft backend reported as zero hits")
	}
	update := req("temporary-02")
	update.Revision = 2
	r := initial.Config.Rules[0]
	r.Groups = []string{"Other"}
	r.Schedule = &policy.Schedule{Timezone: "UTC", StartMinute: 540, EndMinute: 1080, Days: []int{1, 2, 3, 4, 5}}
	update.Config.Rules = []policy.Rule{r}
	if _, err := m.Apply(update); err != nil {
		t.Fatal(err)
	}
	if hitStatus(m) != 409 || !strings.Contains(b.live.Rules, "gfw:anti-lockout") {
		t.Fatal("unsafe pending state")
	}
	now = now.Add(31 * time.Second)
	if err := m.Tick(); err != nil {
		t.Fatal(err)
	}
	if b.live != baseline || m.j.ConfirmedRevision != 1 || m.j.FirewallConfig.Rules[0].Groups[0] != "Office" || m.j.FirewallConfig.Rules[0].Schedule != nil {
		t.Fatal("rollback lost original configuration")
	}
}

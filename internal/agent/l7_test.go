package agent

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
)

func TestRecoverWithoutClassifier(t *testing.T) {
	m, b, _ := testManager(t)
	c := policy.Default()
	c.Rules = []policy.Rule{{ID: "inspect", Name: "Проверка", Chain: "forward", Action: "accept", Protocol: "tcp", Family: "ipv4", Enabled: true, L7: &l7.Policy{Unknown: "log"}}}
	cfg, err := policy.CompileManaged(c, m.safety)
	if err != nil {
		t.Fatal(err)
	}
	m.j.FirewallConfig = &c
	m.j.Confirmed = &Snapshot{true, cfg}
	m.j.ConfirmedRevision = 1
	if err = m.Recover(); err != nil {
		t.Fatal(err)
	}
	if b.live.Rules != cfg || !strings.Contains(cfg, "gfw:anti-lockout") || !strings.Contains(cfg, "queue num 43200") {
		t.Fatal("did not restore confirmed rules")
	}
	if status := m.State().L7; status == nil || status.Running {
		t.Fatal(status)
	}
	r := req("change-disable-l7")
	r.Revision = 2
	if _, err = m.Apply(r); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(r.ID); err != nil {
		t.Fatal(err)
	}
	if m.State().L7 != nil || strings.Contains(b.live.Rules, "queue num 43200") {
		t.Fatal("L7 still active")
	}
}

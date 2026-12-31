package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
)

type profileSensor struct {
	testSensor
	profiles []inspection.Profile
	fail     bool
}

func (s *profileSensor) SyncProfiles(_ ids.Config, pp []inspection.Profile) error {
	if s.fail && len(pp) > 1 {
		return ErrConflict
	}
	s.profiles = slices.Clone(pp)
	return nil
}

func TestInspectionTransaction(t *testing.T) {
	m, fw, _ := testManager(t)
	ips, sensor := &fakeNFT{}, &profileSensor{}
	m.SetIPSBackend(ips)
	m.SetIDSBackend(sensor)
	if _, err := m.Apply(req("baseline")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm("baseline"); err != nil {
		t.Fatal(err)
	}
	a, b := inspection.Profile{Signatures: "alert", Files: "off"}, inspection.Profile{Signatures: "drop", Files: "off"}
	next := req("profile-1")
	next.Revision = 2
	rule := policy.Rule{ID: "first", Name: "first", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", Inspection: &a}
	next.Config.Rules = []policy.Rule{rule, rule}
	next.Config.Rules[1].ID = "second"
	if _, err := m.Apply(next); err == nil {
		t.Fatal("accepted without IPS")
	}
	c := ids.Config{Enabled: true, Mode: "ips", FailurePolicy: "closed", Interfaces: []string{"wan0"}, HomeNet: []string{"192.0.2.0/24"}, Rules: "alert tcp any any -> any any (sid:1000001;)"}
	change := IDSRequest{ID: "ips-change-1", Revision: 1, TimeoutSeconds: 60, Config: c}
	if _, err := m.IDSApply(change); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(change.ID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ips.live.Rules, policy.InspectionMatch(a)+" counter queue num 43102") || strings.Contains(ips.live.Rules, "bypass") {
		t.Fatal("missing closed queue")
	}
	if _, err := m.Apply(next); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(next.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sensor.profiles, []inspection.Profile{a}) {
		t.Fatal(sensor.profiles)
	}
	if _, err := m.IDSPlan(ids.Empty()); err == nil {
		t.Fatal("removed required IPS")
	}
	prior := fw.live
	next.ID = "profile-2"
	next.Revision = 3
	rule.Inspection = &b
	next.Config.Rules = []policy.Rule{rule}
	if _, err := m.Apply(next); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sensor.profiles, []inspection.Profile{b, a}) {
		t.Fatal("prior queue retired early", sensor.profiles)
	}
	if _, err := m.Rollback(next.ID); err != nil {
		t.Fatal(err)
	}
	if fw.live != prior || !slices.Equal(sensor.profiles, []inspection.Profile{a}) {
		t.Fatal("rollback")
	}
	next.ID = "profile-3"
	next.Revision++
	sensor.fail = true
	if _, err := m.Apply(next); err == nil || fw.live != prior || m.State().Pending != nil {
		t.Fatal("listener error didn't roll back", err)
	}
	next.ID = "profile-4"
	next.Revision++
	sensor.fail = false
	if _, err := m.Apply(next); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(next.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sensor.profiles, []inspection.Profile{b}) {
		t.Fatal("listener leak", sensor.profiles)
	}
}

func TestIPSWorkerSnapshot(t *testing.T) {
	t.Setenv("GFW_IPS_WORKERS", "4")
	c := ids.Config{Enabled: true, Mode: "ips", Interfaces: []string{"eth0"}, FailurePolicy: "closed"}
	rules := ipsSnapshot(c).Rules
	if !strings.Contains(rules, "counter queue to symhash mod 4 offset 44016") || strings.Count(rules, "queue to symhash mod 4 offset 44000") != 2 || strings.Contains(rules, "bypass") {
		t.Fatal(rules)
	}
	c.FailurePolicy = "open"
	if !strings.Contains(ipsSnapshot(c).Rules, "queue num 44016-44019 bypass") {
		t.Fatal("missing explicit fail-open policy")
	}
}

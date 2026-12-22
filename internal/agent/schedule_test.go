package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"strings"
	"testing"
	"time"
)

func TestScheduleRefreshAndDurableTransitions(t *testing.T) {
	m, backend, _ := testManager(t)
	now := time.Now().Truncate(time.Second)
	m.now = func() time.Time { return now }
	expires := now.Add(time.Minute)
	request := req("schedule-test-apply")
	request.Config.Rules = []policy.Rule{{ID: "temporary", Name: "temporary", Enabled: true, Chain: "input", Family: "ipv4", Protocol: "udp", DestinationPort: 18090, Action: "accept", Schedule: &policy.Schedule{Timezone: "UTC", EndMinute: 1440, Expires: &expires}}}
	if _, err := m.Apply(request); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(request.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(m.j.ScheduleEvents) != 1 || m.j.ScheduleEvents[0].Status != "active" {
		t.Fatal(m.j.ScheduleEvents)
	}
	now = expires
	if err := m.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(m.j.ScheduleEvents) != 2 || m.j.ScheduleEvents[1].Status != "inactive" {
		t.Fatal(m.j.ScheduleEvents)
	}
	if err := m.Tick(); err != nil || len(m.j.ScheduleEvents) != 2 {
		t.Fatal("duplicate event", err)
	}
	old := backend.replaces
	m.j.ScheduleDay = "old"
	if err := m.Tick(); err != nil {
		t.Fatal(err)
	}
	if backend.replaces <= old || !strings.Contains(backend.live.Rules, "gfw:anti-lockout") || m.j.Pending != nil {
		t.Fatal("daily refresh failed")
	}
}

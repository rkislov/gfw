package policy

import (
	"strings"
	"testing"
	"time"
)

func TestScheduleWeekdayOvernightAndBounds(t *testing.T) {
	s := &Schedule{Timezone: "Europe/Moscow", Days: []int{1}, StartMinute: 22 * 60, EndMinute: 2 * 60}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		instant string
		active  bool
	}{
		{"2026-11-23T18:59:59Z", false},
		{"2026-11-23T19:00:00Z", true},
		{"2026-11-23T22:59:59Z", true},
		{"2026-11-23T23:00:00Z", false},
		{"2026-11-24T19:00:00Z", false},
	} {
		now, _ := time.Parse(time.RFC3339, test.instant)
		if got := s.Active(now); got != test.active {
			t.Errorf("%s active=%v", test.instant, got)
		}
	}
	end, _ := time.Parse(time.RFC3339, "2026-11-23T21:00:00Z")
	s.Expires = &end
	if s.Active(end) {
		t.Fatal("expiry must be exclusive")
	}
}
func TestScheduleDSTAndCompileReplyGuard(t *testing.T) {
	s := &Schedule{Timezone: "Europe/Berlin", Days: []int{1}, StartMinute: 9 * 60, EndMinute: 17 * 60}
	for _, date := range []string{"2026-03-23T08:00:00Z", "2026-03-30T07:00:00Z"} {
		now, _ := time.Parse(time.RFC3339, date)
		if !s.Active(now) {
			t.Fatal("DST offset not applied", date)
		}
	}
	c := Default()
	c.Rules = []Rule{{ID: "temporary", Name: "temporary", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", DestinationPort: 18090, Action: "accept", Schedule: s}}
	text, err := CompileManaged(c, Safety{LANInterface: "lan0", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "typeof meta time") || !strings.Contains(text, "gfw:scheduled-reply:temporary") {
		t.Fatal(text)
	}
	if scheduleTag(generation(c, nil), c.Rules[0]) == generation(c, nil) {
		t.Fatal("reply can bypass calendar")
	}
	c.Rules[0].FastPath = true
	if Validate(c) == nil {
		t.Fatal("scheduled offload accepted")
	}
}

func TestScheduleRepeatedAndMissingDSTMinutes(t *testing.T) {
	s := &Schedule{Timezone: "Europe/Berlin", Days: []int{0}, StartMinute: 150, EndMinute: 165}
	for _, date := range []string{"2026-10-25T00:35:00Z", "2026-10-25T01:35:00Z"} {
		now, _ := time.Parse(time.RFC3339, date)
		found := false
		for _, w := range s.Windows(now) {
			if !now.Before(w.Start) && now.Before(w.End) {
				found = true
			}
		}
		if !s.Active(now) || !found {
			t.Fatal("fold minute missing", date)
		}
	}
	now, _ := time.Parse(time.RFC3339, "2026-03-29T00:00:00Z")
	for _, w := range s.Windows(now) {
		if w.Start.In(mustLocation(t, "Europe/Berlin")).Day() == 29 {
			t.Fatal("nonexistent local interval was generated", w)
		}
	}
}
func mustLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

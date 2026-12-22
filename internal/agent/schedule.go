package agent

import (
	"crypto/sha256"
	"fmt"
	"github.com/rkislov/gfw/internal/connections"
	"github.com/rkislov/gfw/internal/policy"
	"net/http"
	"time"
)

// Rolling kernel time sets cover upcoming windows. They enforce expiry even
// while the panel/agent is down. The agent refreshes the calendar daily.
func (m *Manager) maintainSchedules() error {
	if m.j.Pending != nil || m.j.FirewallConfig == nil {
		return nil
	}
	config := *m.j.FirewallConfig
	if !policy.HasSchedules(config) {
		return m.resetScheduledStates()
	}
	now := m.now().UTC()
	if m.j.ScheduleDay != now.Format("2006-01-02") {
		id := fmt.Sprintf("schedule-%d", now.UnixNano())
		if _, err := m.apply(ApplyRequest{ID: id, Revision: m.j.ConfirmedRevision, TimeoutSeconds: 120, Config: config}); err != nil {
			return err
		}
		m.j.Pending.Record.Kind = "schedule-refresh"
		if _, err := m.confirm(id); err != nil {
			return err
		}
	}
	old := m.j
	states := map[string]bool{}
	changed := false
	for _, rule := range config.Rules {
		if !rule.Enabled || rule.Schedule == nil {
			continue
		}
		active := rule.Schedule.Active(now)
		states[rule.ID] = active
		previous, exists := m.j.ScheduleStates[rule.ID]
		if exists && previous == active {
			continue
		}
		status := "inactive"
		if active {
			status = "active"
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", rule.ID, status, now.UnixNano())))
		event := Record{Kind: "schedule", RuleID: rule.ID, ID: fmt.Sprintf("%x", sum), Revision: m.j.ConfirmedRevision, Status: status, CreatedAt: now, Deadline: rule.Schedule.Next(now)}
		m.appendHistory(event)
		m.j.ScheduleEvents = append(m.j.ScheduleEvents, event)
		if !active && rule.Schedule.ResetStates {
			reset := scheduleReset{RuleID: rule.ID, Label: policy.ScheduledLabel(config, m.safety, rule), ID: event.ID}
			m.j.ScheduleResets = append(m.j.ScheduleResets, reset)
			intent := event
			intent.Status = "reset-request"
			intent.ID = event.ID + "-reset"
			m.j.ScheduleEvents = append(m.j.ScheduleEvents, intent)
		}
		changed = true
	}
	m.j.ScheduleStates = states
	if changed {
		if err := m.save(m.j); err != nil {
			m.j = old
			return err
		}
	}
	return m.resetScheduledStates()
}

type ScheduleStatus struct {
	RuleID string    `json:"rule_id"`
	Active bool      `json:"active"`
	Next   time.Time `json:"next"`
}

func scheduleStatuses(config policy.Config, now time.Time) []ScheduleStatus {
	result := []ScheduleStatus{}
	for _, rule := range config.Rules {
		if rule.Enabled && rule.Schedule != nil {
			result = append(result, ScheduleStatus{rule.ID, rule.Schedule.Active(now), rule.Schedule.Next(now)})
		}
	}
	return result
}
func registerSchedules(mux *http.ServeMux, m *Manager) {
	mux.HandleFunc("GET /v1/schedules/events", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		events := m.j.ScheduleEvents
		if len(events) > 100 {
			events = events[:100]
		}
		jsonResponse(w, 200, events)
	})
	mux.HandleFunc("POST /v1/schedules/ack", func(w http.ResponseWriter, r *http.Request) {
		var ids []string
		if jsonRequest(w, r, &ids) != nil || len(ids) > 100 {
			jsonResponse(w, 400, map[string]string{"error": "invalid acknowledgement"})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		selected := map[string]bool{}
		for _, id := range ids {
			selected[id] = true
		}
		old := m.j.ScheduleEvents
		keep := []Record{}
		for _, event := range old {
			if !selected[event.ID] {
				keep = append(keep, event)
			}
		}
		m.j.ScheduleEvents = keep
		if err := m.save(m.j); err != nil {
			m.j.ScheduleEvents = old
			jsonResponse(w, 500, map[string]string{"error": "cannot save audit acknowledgement"})
			return
		}
		jsonResponse(w, 200, map[string]bool{"ok": true})
	})
}

type scheduleReset struct {
	RuleID string `json:"rule_id"`
	Label  uint64 `json:"label"`
	ID     string `json:"id"`
}

func (m *Manager) resetScheduledStates() error {
	for len(m.j.ScheduleResets) > 0 {
		reset := m.j.ScheduleResets[0]
		result, err := connections.DeleteLabel(reset.Label, m.safety)
		if err != nil {
			return err
		}
		if result.Failed > 0 {
			return fmt.Errorf("cannot reset %d scheduled connections", result.Failed)
		}
		old := m.j
		m.j.ScheduleEvents = append(m.j.ScheduleEvents, Record{Kind: "schedule", RuleID: reset.RuleID, ID: reset.ID + "-reset-result", Status: "reset-completed", Revision: m.j.ConfirmedRevision, CreatedAt: m.now().UTC(), Error: fmt.Sprintf("deleted=%d protected=%d missing=%d", result.Deleted, result.Protected, result.Missing)})
		m.j.ScheduleResets = m.j.ScheduleResets[1:]
		if err := m.save(m.j); err != nil {
			m.j = old
			return err
		}
	}
	return nil
}

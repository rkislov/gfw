package agent

import (
	"errors"
	"maps"
	"time"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
)

// Stage both generations before the atomic nft replacement. Rollback and
// confirmation remove the obsolete bindings only after the table switch.
func (m *Manager) syncL7(next *policy.Config, revision int64, keep bool) error {
	set := m.j.FirewallConfig.L7Bindings(m.safety, m.j.ConfirmedRevision)
	if keep {
		maps.Copy(set, next.L7Bindings(m.safety, revision))
	}
	if m.auditSocket != "" {
		m.dpiRetry = m.now().Add(5 * time.Second)
		if err := m.auditCall("POST", "l7", set, nil); err != nil {
			return err
		}
		m.dpiExpected = len(set) > 0
		m.dpiRetry = time.Time{}
		return nil
	}
	return m.applyBindings(set)
}
func (m *Manager) applyBindings(set map[uint64]l7.Binding) error {
	if len(set) == 0 {
		m.dpi.Close()
		m.dpi = nil
		m.dpiRetry = time.Time{}
		return nil
	}
	m.dpiRetry = m.now().Add(30 * time.Second)
	if m.traffic == nil {
		return errors.New("L7 требует включённый сбор трафика")
	}
	if m.dpi == nil || !m.dpi.Status().Running {
		m.dpi.Close()
		e, err := l7.Open(m.traffic)
		if err != nil {
			return err
		}
		m.dpi = e
	}
	m.dpi.Sync(set)
	m.dpiRetry = time.Time{}
	return nil
}

func (m *Manager) StopQueues() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeAudit()
	m.dpi.Close()
}
func (m *Manager) l7Status() *l7.Status {
	if m.auditSocket != "" {
		return m.auditState().DPI
	}
	if m.dpi == nil && !m.dpiRetry.IsZero() {
		return &l7.Status{Running: false}
	}
	return m.dpi.Status()
}
func (m *Manager) maintainL7() error {
	if m.auditSocket != "" {
		if m.now().Before(m.dpiRetry) || m.dpiRetry.IsZero() && (!m.dpiExpected || m.l7Running()) {
			return nil
		}
	} else {
		if m.dpi != nil && m.dpi.Status().Running {
			return nil
		}
		if m.dpi == nil && m.dpiRetry.IsZero() || m.now().Before(m.dpiRetry) {
			return nil
		}
	}
	if p := m.j.Pending; p != nil && p.FirewallConfig != nil {
		return m.syncL7(p.FirewallConfig, p.Record.Revision, true)
	}
	return m.syncL7(nil, 0, false)
}

package agent

import (
	"errors"

	"github.com/rkislov/gfw/internal/l7"
)

// Called under the manager lock. Keep the listener through the entire
// confirmation window, including a possible rollback to an audited policy.
func (m *Manager) closeAudit() {
	if m.stopAudit != nil {
		m.stopAudit()
		m.stopAudit = nil
	}
}
func (m *Manager) ensureAudit() error {
	if m.traffic == nil {
		return errors.New("аудит пакетов требует сборщика трафика")
	}
	if m.traffic.AuditReady() {
		return nil
	}
	m.closeAudit()
	stop, err := l7.StartAudit(m.traffic)
	if err != nil {
		return err
	}
	m.stopAudit = stop
	return nil
}
func (m *Manager) maintainAudit() error {
	p := m.j.Pending
	if (m.j.FirewallConfig != nil && m.j.FirewallConfig.PacketAudit) || (p != nil && p.FirewallConfig != nil && p.FirewallConfig.PacketAudit) {
		return m.ensureAudit()
	}
	m.closeAudit()
	return nil
}

package agent

import (
	"errors"
	"slices"

	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/tuning"
)

func (m *Manager) EnableAdapters(dir, ip string) error {
	m.adapters = tuning.NewController(dir)
	m.adapterIP = ip
	if e := m.adapters.Recover(); e != nil {
		m.adapters = nil
		return e
	}
	return nil
}
func (m *Manager) adaptersRun(action string, r tuning.Request) ([]tuning.Adapter, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.adapters == nil || m.stopping {
		return nil, errors.New("настройка адаптеров недоступна")
	}
	if m.j.Pending != nil && action != "plan" && action != "restore" {
		return nil, ErrConflict
	}
	var guard tuning.Guard
	protected, e := (netconfig.Linux{IP: m.adapterIP, LAN: m.safety.LANInterface}).ProtectedLinks()
	if e != nil {
		return nil, e
	}
	guard.LAN = protected
	for _, card := range m.networkConfig().Cards {
		guard.Managed = append(guard.Managed, card.Interface)
	}
	if c := m.idsConfig(); c.Enabled {
		guard.IDS = c.Interfaces
	}
	if c := m.j.XDPConfirmed; c != nil {
		guard.XDP = c.Interfaces
	}
	if action == "restore" && (slices.Contains(guard.LAN, r.Name) || m.adapters.Conflicts(r.Name, guard)) {
		return nil, errors.New("адаптер теперь защищён или занят службой")
	}
	return m.adapters.Run(action, r, guard, m.now())
}

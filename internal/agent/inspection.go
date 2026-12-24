package agent

import (
	"errors"
	"fmt"
	"slices"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
)

type inspectionBackend interface {
	SyncProfiles(ids.Config, []inspection.Profile) error
}

func (m *Manager) inspectionConfig(c ids.Config) ids.Config {
	c.Profiles = m.j.FirewallConfig.InspectionProfiles()
	return c
}

func (m *Manager) checkInspections(next *policy.Config) error {
	profiles := next.InspectionProfiles()
	c := m.idsConfig()
	if err := ids.ValidateProfiles(c, profiles); err != nil {
		return err
	}
	if !slices.ContainsFunc(profiles, inspection.Profile.Inspect) {
		return nil
	}
	if _, ok := m.ids.(inspectionBackend); !ok || !m.queueIntact() {
		return errors.New("проверка по правилам требует активной таблицы Suricata IPS и совместимого агента")
	}
	if err := m.ids.Verify(c); err != nil {
		return fmt.Errorf("Suricata IPS недоступна: %w", err)
	}
	return nil
}

// Workers are staged before nft replacement. Both sets remain available while
// confirmation is pending. A restart recreates workers from the durable policy.
func (m *Manager) syncInspections(next, prior *policy.Config, keepPrior bool) error {
	profiles := next.InspectionProfiles()
	previous := prior.InspectionProfiles()
	if !slices.ContainsFunc(profiles, inspection.Profile.Inspect) && !slices.ContainsFunc(previous, inspection.Profile.Inspect) {
		return nil
	}
	backend, ok := m.ids.(inspectionBackend)
	if !ok {
		return errors.New("агент не поддерживает профили Suricata")
	}
	if keepPrior {
		for _, p := range previous {
			if !slices.Contains(profiles, p) {
				profiles = append(profiles, p)
			}
		}
	}
	return backend.SyncProfiles(m.idsConfig(), profiles)
}

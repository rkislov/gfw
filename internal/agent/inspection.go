package agent

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/rkislov/gfw/internal/connections"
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
	if err := m.checkHTTPS(next, c); err != nil {
		return err
	}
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

func (m *Manager) checkHTTPS(next *policy.Config, c ids.Config) error {
	if !next.HasHTTPS() {
		return nil
	}
	if _, ok := m.ids.(ids.DownloadScanner); !ok || !c.Enabled {
		return errors.New("для HTTPS подтвердите настройки Suricata")
	}
	for _, r := range next.Rules {
		if !r.Enabled || r.HTTPS == nil {
			continue
		}
		if r.HTTPS.Files != "off" && c.FileIOC.Count() == 0 {
			return fmt.Errorf("%s требует файловые IOC", r.Name)
		}
		if r.HTTPS.Signatures != "off" && c.ET == nil && strings.TrimSpace(c.Rules) == "" {
			return fmt.Errorf("%s требует сигнатуры Suricata", r.Name)
		}
	}
	return nil
}

func (m *Manager) httpsTarget(t inspection.Tuple) (inspection.Target, error) {
	ip, label, err := connections.HTTPSDestination(t)
	if err != nil {
		return inspection.Target{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.j.FirewallConfig
	if p := m.j.Pending; p != nil && p.FirewallConfig != nil {
		c = p.FirewallConfig
	}
	if c != m.httpsConfig {
		m.httpsRules = c.HTTPSRules(m.safety)
		m.httpsConfig = c
	}
	target, ok := m.httpsRules[label]
	if !ok {
		return inspection.Target{}, errors.New("неизвестное правило HTTPS")
	}
	target.Destination = ip
	return target, nil
}

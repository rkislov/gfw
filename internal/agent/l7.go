package agent

import (
	"errors"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
	"maps"
)

// Stage both generations before the atomic nft replacement. Rollback and
// confirmation remove the obsolete bindings only after the table switch.
func (m *Manager) syncL7(next *policy.Config, revision int64, keep bool) error {
	set := m.j.FirewallConfig.L7Bindings(m.safety, m.j.ConfirmedRevision)
	if keep {
		maps.Copy(set, next.L7Bindings(m.safety, revision))
	}
	if len(set) == 0 {
		m.dpi.Close()
		m.dpi = nil
		return nil
	}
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
	return nil
}

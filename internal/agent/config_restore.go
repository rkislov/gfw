package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/journalformat"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/wireguard"
)

// The previous journal defines exactly which persistent links may be removed.
// The backup service owns this handoff. No HTTP request can supply it.
func (m *Manager) restoreTransition() error {
	path := filepath.Join(filepath.Dir(m.disk.path), "restore-from.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var old journal
	if len(raw) > journalLimit || json.Unmarshal(raw, &old) != nil || old.Pending != nil || m.j.Pending != nil {
		return errors.New("invalid backup handoff")
	}
	// Only a brand new node has the exact empty handoff written by backup.layout.apply.
	if string(raw) != "{}" && !journalformat.Supported(old.Version) {
		return errors.New("unsupported backup handoff version")
	}
	if old.Safety.LANInterface != "" && old.Safety != m.safety {
		return errors.New("backup LAN binding mismatch")
	}
	if m.j.Confirmed == nil && old.Confirmed != nil {
		// Undo on a newly provisioned node that originally had no managed table.
		if err = m.backend.Replace(Snapshot{}); err != nil {
			return err
		}
	}
	if old.IDSConfirmed != nil && old.IDSConfirmed.Inline() || m.j.IDSConfirmed != nil && m.j.IDSConfirmed.Inline() {
		target := ids.Config{}
		if m.j.IDSConfirmed != nil {
			target = *m.j.IDSConfirmed
		}
		if err = m.restoreIPS(target); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(old.NetworkConfirmed, m.j.NetworkConfirmed) {
		if m.network == nil {
			return errors.New("network backend unavailable")
		}
		from, to := netconfig.Empty(), netconfig.Empty()
		if old.NetworkConfirmed != nil {
			from = *old.NetworkConfirmed
		}
		if m.j.NetworkConfirmed != nil {
			to = *m.j.NetworkConfirmed
		}
		previous, _, e := m.network.Prepare(to, from)
		if e != nil {
			// On a retry the target may already own the on-disk configuration.
			if m.network.Verify(to) != nil {
				return e
			}
		} else if e = m.network.Activate(to, from); e != nil {
			return errors.Join(e, m.network.Restore(previous))
		}
		if e = m.activateWAN(to, from); e != nil {
			return e
		}
	}
	if !reflect.DeepEqual(old.WireGuardConfirmed, m.j.WireGuardConfirmed) {
		if m.wireguard == nil {
			return errors.New("WireGuard backend unavailable")
		}
		from, to := wireguard.Empty(), wireguard.Empty()
		if old.WireGuardConfirmed != nil {
			from = *old.WireGuardConfirmed
		}
		if m.j.WireGuardConfirmed != nil {
			to = *m.j.WireGuardConfirmed
		}
		if err = m.wireguard.Activate(to, from); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

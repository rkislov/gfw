package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func tableReadback(target, actual Snapshot) string {
	if !target.Exists || !actual.Exists || target.Rules == "" || actual.Rules == "" {
		return ""
	}
	h := sha256.New()
	for _, s := range []string{target.Rules, actual.Rules} {
		sum := sha256.Sum256([]byte(s))
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A table replacement can flush outstanding NFQUEUE verdicts. Only skip it
// for a confirmed, static table. Snapshot deliberately strips dynamic set
// members, so those tables still need their normal reconciliation.
func (m *Manager) recoverFilter() error {
	target := m.j.Confirmed
	if target == nil {
		return nil
	}
	if err := m.checkAuditWidth(*target); err != nil {
		return err
	}
	canReuse := m.j.Pending == nil && target.Exists && !strings.Contains(target.Rules, "portal_") &&
		!strings.Contains(target.Rules, "gfw_tmp") && len(m.bans.Active) == 0
	if canReuse {
		live, err := m.backend.Snapshot()
		if err != nil {
			return err
		}
		if live.Exists && (live == *target || m.j.ConfirmedReadback != "" && tableReadback(*target, live) == m.j.ConfirmedReadback) {
			return nil
		}
	}
	// Even nft -c stages deletion of live hooks. Avoid it on a match.
	if err := m.checkFirewall(*target); err != nil {
		return err
	}
	if err := m.replaceFirewall(*target, m.j.FirewallConfig); err != nil {
		return err
	}
	if canReuse {
		live, err := m.backend.Snapshot()
		if err != nil {
			return err
		}
		if !live.Exists {
			return ErrConflict
		}
		digest := tableReadback(*target, live)
		if digest != m.j.ConfirmedReadback {
			next := m.j
			next.ConfirmedReadback = digest
			if err = m.save(next); err != nil {
				return err
			}
			m.j = next
		}
	}
	return nil
}

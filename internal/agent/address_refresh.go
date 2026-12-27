package agent

import (
	"bytes"
	"errors"
	"reflect"

	"github.com/rkislov/gfw/internal/policy"
)

// A schedule authorizes only the membership of the selected sources to
// change. Independently enforce this on the agent under the operation lock.
func (m *Manager) RefreshSources(req ApplyRequest) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.j.Pending != nil || m.j.Confirmed == nil || m.j.FirewallConfig == nil || req.Revision != m.j.ConfirmedRevision+1 {
		return Record{}, ErrConflict
	}
	next := policy.Canonical(req.Config)
	allowed := policy.Canonical(*m.j.FirewallConfig)
	changed := false
	for i, g := range next.AddressGroups {
		if i >= len(allowed.AddressGroups) || len(g.Sources) != len(allowed.AddressGroups[i].Sources) {
			return Record{}, ErrConflict
		}
		for k, src := range g.Sources {
			old := &allowed.AddressGroups[i].Sources[k]
			if old.IntervalMinutes == 0 || bytes.Equal(old.Data, src.Data) {
				continue
			}
			if old.Count >= 100 && src.Count*10 < old.Count {
				return Record{}, ErrConflict
			}
			old.Data, old.Count, old.Registry = src.Data, src.Count, src.Registry
			changed = true
		}
	}
	if !changed || !reflect.DeepEqual(next, allowed) {
		return Record{}, ErrConflict
	}
	r, err := m.apply(req)
	if err != nil {
		return Record{}, err
	}
	if r.Status != "pending" {
		return Record{}, ErrConflict
	}
	r, err = m.confirm(req.ID)
	if err != nil && m.j.Pending != nil && m.j.Pending.Record.ID == req.ID && m.j.Pending.Record.Status == "pending" {
		_, rb := m.rollback("scheduled source confirmation failed")
		err = errors.Join(err, rb)
	}
	return r, err
}

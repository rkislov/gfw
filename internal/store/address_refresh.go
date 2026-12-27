package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Operational timestamps do not belong in the policy or its generation hash.
type SourceStatus struct {
	Registry string    `json:"registry_updated_at,omitempty"`
	Group    string    `json:"group"`
	Family   string    `json:"family"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Attempt  time.Time `json:"attempt"`
	Success  time.Time `json:"success,omitzero"`
	Error    string    `json:"error,omitempty"`
}

func (s *Store) SourceStatuses(ctx context.Context) ([]SourceStatus, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT body FROM address_refresh WHERE id=1").Scan(&raw)
	out := []SourceStatus{}
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal([]byte(raw), &out)
	return out, err
}

func (s *Store) RecordSourceStatuses(ctx context.Context, states []SourceStatus) error {
	raw, err := json.Marshal(states)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO address_refresh VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", string(raw))
	return err
}

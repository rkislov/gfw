package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/rkislov/gfw/internal/plugins"
)

func (s *Store) Installed(ctx context.Context) ([]plugins.Manifest, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT body FROM installed_plugins ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []plugins.Manifest{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		m, err := plugins.Parse(raw)
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

func (s *Store) SetPlugin(ctx context.Context, actor, id, previous string, m *plugins.Manifest) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	var old plugins.Manifest
	err = tx.QueryRowContext(ctx, "SELECT body FROM installed_plugins WHERE id=?", id).Scan(&raw)
	conflict := errors.New("Версия изменилась. Обновите каталог")
	if err == nil {
		old, err = plugins.Parse(raw)
		if err != nil || old.Digest() != previous {
			return conflict
		}
	} else if !errors.Is(err, sql.ErrNoRows) || previous != "" || m == nil {
		return conflict
	}
	action := "plugin.remove:"
	version := old.Version
	if m == nil {
		_, err = tx.ExecContext(ctx, "DELETE FROM installed_plugins WHERE id=?", id)
	} else {
		if m.ID != id || m.Validate() != nil || m.Version <= old.Version {
			return conflict
		}
		action = "plugin.install:"
		version = m.Version
		raw, _ = json.Marshal(m)
		_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO installed_plugins(id,body) VALUES(?,?)", id, raw)
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit(at,actor,action,revision) VALUES(?,?,?,?)", time.Now().UTC().Format(time.RFC3339Nano), actor, action+id, version); err != nil {
		return err
	}
	return tx.Commit()
}

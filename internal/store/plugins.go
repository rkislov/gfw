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
	return readInstalled(ctx, s.db)
}
func readInstalled(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]plugins.Manifest, error) {
	rows, err := db.QueryContext(ctx, "SELECT body FROM installed_plugins ORDER BY id")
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

type PluginChange struct {
	ID, Previous string
	Manifest     *plugins.Manifest
}

// Commit all approved plugin versions and their audit records together.
func (s *Store) SetPlugins(ctx context.Context, actor string, changes []PluginChange) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, change := range changes {
		if err := changePlugin(ctx, tx, actor, change.ID, change.Previous, change.Manifest); err != nil {
			return err
		}
	}
	list, err := readInstalled(ctx, tx)
	if err != nil {
		return err
	}
	if err = plugins.CheckDependencies(list); err != nil {
		return err
	}
	return tx.Commit()
}
func changePlugin(ctx context.Context, tx *sql.Tx, actor, id, previous string, m *plugins.Manifest) error {
	var err error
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
	return nil
}

func (s *Store) PluginSource(ctx context.Context) (plugins.Source, error) {
	var raw []byte
	var cfg plugins.Source
	err := s.db.QueryRowContext(ctx, "SELECT body FROM plugin_source WHERE id=1").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return plugins.Source{Mode: "system", Minutes: 60}, nil
	}
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(raw, &cfg)
	return cfg, err
}
func (s *Store) SavePluginSource(ctx context.Context, actor string, cfg plugins.Source) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	raw, _ := json.Marshal(cfg)
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO plugin_source(id,body) VALUES(1,?)", raw); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit(at,actor,action,revision) VALUES(?,?,?,?)", time.Now().UTC().Format(time.RFC3339Nano), actor, "plugin.source:"+cfg.Mode, cfg.Minutes); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UPS(ctx context.Context) (plugins.UPS, error) {
	var cfg plugins.UPS
	err := s.db.QueryRowContext(ctx, "SELECT address,name FROM plugin_ups WHERE id=1").Scan(&cfg.Address, &cfg.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return plugins.UPS{Address: "127.0.0.1", Name: "ups"}, nil
	}
	return cfg, err
}

func (s *Store) SaveUPS(ctx context.Context, actor string, cfg plugins.UPS) error {
	if !cfg.Valid() {
		return errors.New("некорректные параметры ИБП")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO plugin_ups(id,address,name) VALUES(1,?,?)", cfg.Address, cfg.Name); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit(at,actor,action,revision) VALUES(?,?,?,?)", time.Now().UTC().Format(time.RFC3339Nano), actor, "plugin.nut.save", 0); err != nil {
		return err
	}
	return tx.Commit()
}

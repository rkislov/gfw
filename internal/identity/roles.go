package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

type Role struct {
	Name     string   `json:"name"`
	Rights   []string `json:"rights"`
	Members  []string `json:"members"`
	Revision int64    `json:"revision"`
}

var roleName = regexp.MustCompile(`^[\pL\pN][\pL\pN _.\-]{0,47}$`)

func (s *Store) Roles(ctx context.Context) ([]Role, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.name,r.rights,r.revision,coalesce(m.username,'') FROM operator_roles r LEFT JOIN operator_members m ON m.role=r.name ORDER BY r.name,m.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Role{}
	for rows.Next() {
		var role Role
		var rights, user string
		if err := rows.Scan(&role.Name, &rights, &role.Revision, &user); err != nil {
			return nil, err
		}
		if len(list) == 0 || list[len(list)-1].Name != role.Name {
			if err := json.Unmarshal([]byte(rights), &role.Rights); err != nil {
				return nil, err
			}
			role.Members = []string{}
			list = append(list, role)
		}
		if user != "" {
			p := &list[len(list)-1]
			p.Members = append(p.Members, user)
		}
	}
	return list, rows.Err()
}

func (s *Store) Rights(ctx context.Context, user string) ([]string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT r.rights FROM operator_roles r JOIN operator_members m ON r.name=m.role JOIN users u ON u.name=m.username WHERE u.name=? AND u.disabled=0 AND u.role='user'`, user).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rights []string
	err = json.Unmarshal([]byte(raw), &rights)
	return rights, err
}

func (s *Store) ChangeRole(ctx context.Context, r Role, remove bool) error {
	if !roleName.MatchString(r.Name) || strings.TrimSpace(r.Name) != r.Name || strings.EqualFold(r.Name, "admin") || strings.EqualFold(r.Name, "user") || (!remove && len(r.Rights) == 0) {
		return errors.New("Проверьте название роли и её права")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	raw, _ := json.Marshal(r.Rights)
	var result sql.Result
	switch {
	case remove:
		result, err = tx.ExecContext(ctx, "DELETE FROM operator_roles WHERE name=? AND revision=?", r.Name, r.Revision)
	case r.Revision == 0:
		result, err = tx.ExecContext(ctx, "INSERT INTO operator_roles(name,rights,revision) VALUES(?,?,1)", r.Name, string(raw))
	default:
		result, err = tx.ExecContext(ctx, "UPDATE operator_roles SET rights=?,revision=revision+1 WHERE name=? AND revision=?", string(raw), r.Name, r.Revision)
	}
	if err != nil {
		return errors.New("Не удалось записать роль. Проверьте уникальность имени")
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return errors.New("Роль уже изменена. Обновите список")
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM operator_members WHERE role=?", r.Name); err != nil {
		return err
	}
	if !remove {
		for _, user := range r.Members {
			res, e := tx.ExecContext(ctx, "INSERT INTO operator_members(username,role) SELECT name,? FROM users WHERE name=? AND role='user'", r.Name, user)
			if e != nil {
				return errors.New("Пользователь уже состоит в роли")
			}
			if n, e := res.RowsAffected(); e != nil || n != 1 {
				return errors.New("Назначать роль можно только существующему пользователю без прав администратора")
			}
		}
	}
	return tx.Commit()
}

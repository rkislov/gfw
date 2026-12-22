package backup

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// Run as gfw with both daemons stopped. Never replay a historical SIEM queue,
// erase the local audit trail, or undo certificate revocations on a shared CA.
func reconcilePanel(f files, dir string) error {
	stage, err := os.MkdirTemp("", "gfw-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for _, rel := range []string{"pki/pki.db", "identity/identity.db", "gfw.db"} {
		key := "panel/" + rel
		tmp := filepath.Join(stage, filepath.Base(rel))
		if err = os.WriteFile(tmp, f[key], 0600); err != nil {
			return err
		}
		db, e := openDB(tmp, "rw")
		if e != nil {
			return e
		}
		e = reconcileDB(db, dir, rel)
		if e = errors.Join(e, db.Close()); e != nil {
			return e
		}
		if f[key], err = readFile(tmp, maxPlain); err != nil {
			return err
		}
	}
	return nil
}
func reconcileDB(db *sql.DB, dir, rel string) error {
	live := url.URL{Scheme: "file", Path: filepath.Join(dir, rel), RawQuery: "mode=ro"}
	if _, err := db.Exec("ATTACH DATABASE ? AS live", live.String()); err != nil {
		return err
	}
	var sqlText string
	switch rel {
	case "pki/pki.db":
		var stale bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM main.certificates t JOIN live.certificates l ON t.id=l.id
 WHERE t.crl_number<l.crl_number OR (json_extract(l.meta,'$.revoked_at') IS NOT NULL AND json_extract(t.meta,'$.revoked_at') IS NULL))`).Scan(&stale); err != nil {
			return err
		}
		if stale {
			return errors.New("копия устарела, восстановление отменило бы отзыв сертификата")
		}
		sqlText = `DELETE FROM main.vault_audit; INSERT INTO main.vault_audit SELECT * FROM live.vault_audit; DELETE FROM main.acme_challenges;`
	case "identity/identity.db":
		sqlText = `UPDATE main.users AS u SET pending=NULL, pending_until=0,
 last_step=max(last_step,coalesce((SELECT last_step FROM live.users l WHERE l.name=u.name), -1));`
	case "gfw.db":
		sqlText = `DELETE FROM main.audit; INSERT INTO main.audit SELECT * FROM live.audit;
 DELETE FROM main.fess_events; INSERT INTO main.fess_events SELECT * FROM live.fess_events;
 DELETE FROM main.siem_traffic_queue;
 INSERT INTO main.siem_traffic_queue SELECT * FROM live.siem_traffic_queue WHERE
  EXISTS(SELECT 1 FROM main.siem t JOIN live.siem l ON t.address=l.address AND t.transport=l.transport AND t.enabled=l.enabled);
 UPDATE main.siem SET audit_cursor=(SELECT audit_cursor FROM live.siem),ids_cursor=(SELECT ids_cursor FROM live.siem);`
	}
	_, err := db.Exec(sqlText)
	return err
}

package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/rkislov/gfw/internal/traffic"
)

// Keep only names, not copies of potentially large policy feeds. Preserve
// the previous revision for the default NFLOG retention period, even when
// the active policy is older than the draft being edited.
const natNamesSchema = `
CREATE TABLE IF NOT EXISTS nat_names(
 revision INTEGER NOT NULL, rule TEXT NOT NULL, name TEXT NOT NULL, expires INTEGER,
 PRIMARY KEY (revision,rule)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS nat_expiry ON nat_names(expires);
INSERT OR IGNORE INTO nat_names(revision,rule,name)
 SELECT c.revision,'@nat-'||json_extract(n.value,'$.id'),json_extract(n.value,'$.name')
 FROM config c,json_each(c.body,'$.nat') n;
CREATE TRIGGER IF NOT EXISTS nat_names_update AFTER UPDATE OF revision,body ON config BEGIN
 DELETE FROM nat_names WHERE expires < unixepoch();
 UPDATE nat_names SET expires=unixepoch()+90*86400 WHERE revision=OLD.revision;
 INSERT OR REPLACE INTO nat_names(revision,rule,name)
 SELECT NEW.revision,'@nat-'||json_extract(n.value,'$.id'),json_extract(n.value,'$.name')
 FROM json_each(NEW.body,'$.nat') n;
END;`

// Resolve just the displayed page. Never use a newer draft's name for an
// older match, or send unrelated policy objects to journal readers.
func (s *Store) NATNames(ctx context.Context, events []traffic.Event) error {
	type key struct {
		Revision int64
		Rule     string
	}
	wanted := map[key]bool{}
	var keys []key
	for _, e := range events {
		k := key{e.Revision, e.Rule}
		if strings.HasPrefix(e.Rule, "@nat-") && !wanted[k] {
			wanted[k] = true
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT n.revision,n.rule,n.name FROM json_each(?) j
 CROSS JOIN nat_names n WHERE n.revision=json_extract(j.value,'$.Revision') AND n.rule=json_extract(j.value,'$.Rule')`, string(raw))
	if err != nil {
		return err
	}
	defer rows.Close()
	names := map[key]string{}
	for rows.Next() {
		var k key
		var name string
		if err := rows.Scan(&k.Revision, &k.Rule, &name); err != nil {
			return err
		}
		names[k] = name
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, e := range events {
		events[i].RuleName = names[key{e.Revision, e.Rule}]
	}
	return nil
}

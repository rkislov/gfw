package backup

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/rkislov/gfw/internal/journalformat"
	"github.com/rkislov/gfw/internal/traffic"
	_ "modernc.org/sqlite"
)

// A checkpoint records the saved drafts and the independently confirmed agent state.
type revisions map[string]int64
type image struct {
	Undo      bool
	Files     files
	Revisions revisions
}
type layout struct {
	dirs  map[string]string
	group int
	panel func(*image, bool) error
}

func atomic(name string, b []byte, group int) error {
	dir := filepath.Dir(name)
	f, err := os.CreateTemp(dir, ".gfw-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if group >= 0 {
		if err = f.Chown(-1, group); err != nil {
			return err
		}
		if err = f.Chmod(0640); err != nil {
			return err
		}
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), name); err != nil {
		return err
	}
	return syncDir(dir)
}
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func readFile(name string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, invalid
	}
	if info.Size() > maxBytes {
		return nil, tooLarge
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if int64(len(raw)) > maxBytes {
		return nil, tooLarge
	}
	return raw, err
}
func names(root, dir string) ([]string, error) {
	list := append([]string{}, fixed[root]...)
	for _, sub := range trees[root] {
		entries, e := os.ReadDir(filepath.Join(dir, sub))
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		for _, entry := range entries {
			rel := sub + "/" + entry.Name()
			if !entry.IsDir() && allowed(root+"/"+rel) {
				list = append(list, rel)
			}
		}
	}
	return list, nil
}
func openDB(name string, mode string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: name, RawQuery: "mode=" + mode + "&_pragma=busy_timeout(5000)&_pragma=trusted_schema(0)"}
	db, err := sql.Open("sqlite", u.String())
	if err == nil {
		db.SetMaxOpenConns(1)
	}
	return db, err
}
func snapshotDB(name, rel string, rev revisions, limit int64) ([]byte, error) {
	// VACUUM INTO includes committed WAL pages without copying a live WAL or SHM.
	db, err := openDB(name, "ro")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	dir, err := os.MkdirTemp("", "gfw-snapshot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	dest := filepath.Join(dir, "snapshot.db")
	if _, err = db.Exec("VACUUM INTO ?", dest); err != nil {
		return nil, err
	}
	copyDB, err := openDB(dest, "ro")
	if err != nil {
		return nil, err
	}
	defer copyDB.Close()
	var check string
	if err = copyDB.QueryRow("PRAGMA quick_check").Scan(&check); err != nil || check != "ok" {
		return nil, invalid
	}
	switch rel {
	case "gfw.db":
		for label, table := range map[string]string{"Правила": "config", "Сеть": "network_config", "DNS и DHCP": "services_config", "WireGuard": "wireguard_config", "OpenVPN": "openvpn_config", "OpenVPN (служба)": "openvpn_runtime_config", "IPsec": "ipsec_config", "Suricata": "ids_config", "FESS": "fess_config", "SIEM": "siem"} {
			var v int64
			if err = copyDB.QueryRow("SELECT coalesce(max(revision),0) FROM " + table).Scan(&v); err != nil {
				return nil, err
			}
			rev[label] = v
		}
	case "pki/pki.db":
		var pending string
		if err = copyDB.QueryRow("SELECT pending_id FROM panel_tls WHERE id=1").Scan(&pending); err != nil {
			return nil, err
		}
		if pending != "" {
			return nil, errors.New("сначала подтвердите изменение TLS")
		}
	}
	return readFile(dest, limit)
}
func collect(im *image, root, dir string) error {
	list, err := names(root, dir)
	if err != nil {
		return err
	}
	remaining := int64(maxPlain)
	for _, raw := range im.Files {
		remaining -= int64(len(raw))
	}
	for _, rel := range list {
		full := filepath.Join(dir, rel)
		info, e := os.Lstat(full)
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() || len(im.Files) >= maxFiles {
			return invalid
		}
		var data []byte
		if strings.HasSuffix(rel, ".db") {
			data, e = snapshotDB(full, rel, im.Revisions, remaining)
		} else {
			data, e = readFile(full, remaining)
		}
		if e != nil {
			return fmt.Errorf("%s: %w", rel, e)
		}
		remaining -= int64(len(data))
		im.Files[root+"/"+rel] = data
	}
	return nil
}
func install(f files, root, dir string, group int) error {
	list, err := names(root, dir)
	if err != nil {
		return err
	}
	for _, rel := range list {
		full := filepath.Join(dir, rel)
		suffixes := []string{}
		if strings.HasSuffix(rel, ".db") {
			suffixes = []string{"-shm", "-wal", "-journal"}
		}
		if _, ok := f[root+"/"+rel]; !ok {
			suffixes = append(suffixes, "")
		}
		for _, suffix := range suffixes {
			if e := os.Remove(full + suffix); e != nil && !errors.Is(e, fs.ErrNotExist) {
				return e
			}
		}
	}
	for name, b := range f {
		area, rel, _ := strings.Cut(name, "/")
		if area != root {
			continue
		}
		if !allowed(name) {
			return invalid
		}
		full := filepath.Join(dir, rel)
		if err = os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			return err
		}
		gid := -1
		if root == "etc" && strings.HasPrefix(rel, "gfw/") {
			gid = group
		}
		if err = atomic(full, b, gid); err != nil {
			return err
		}
	}
	return nil
}

type journal struct {
	Pending   json.RawMessage `json:"pending"`
	Confirmed json.RawMessage `json:"confirmed"`
	Safety    json.RawMessage `json:"safety"`
	Backend   string          `json:"network_backend"`
	Revision  int64           `json:"confirmed_revision"`
	XDP       int64           `json:"xdp_revision"`
	Version   int             `json:"version"`
}

func parseJournal(data []byte) (journal, error) {
	var j journal
	if len(data) == 0 {
		return j, nil
	}
	if len(data) > journalformat.MaxBytes || json.Unmarshal(data, &j) != nil || !journalformat.Supported(j.Version) {
		return j, invalid
	}
	// The agent switches from indented to compact JSON for large DNS feeds.
	// Only compare the binding itself, independent of the surrounding format.
	if len(j.Safety) > 0 {
		var compact bytes.Buffer
		if json.Compact(&compact, j.Safety) != nil {
			return j, invalid
		}
		j.Safety = compact.Bytes()
	}
	if len(j.Pending) > 0 && string(j.Pending) != "null" {
		return j, errors.New("сначала подтвердите или отмените изменения агента")
	}
	return j, nil
}
func (l layout) queue(f files, restore bool) error {
	file := filepath.Join(l.dirs["agent"], "traffic/spool.db")
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) && (!restore || f["queue-limit"] == nil) {
		return nil
	}
	db, err := openDB(file, "rw")
	if err != nil {
		return err
	}
	defer db.Close()
	var cfg traffic.QueueConfig
	if !restore {
		if err = db.QueryRow("SELECT capacity,limit_mib FROM queue_config,queue_disk").Scan(&cfg.Limit, &cfg.DiskMiB); err != nil {
			return err
		}
		if cfg.Mode, err = traffic.ReadQueueMode(context.Background(), db); err != nil {
			return err
		}
		f["queue-limit"], err = json.Marshal(cfg)
		return err
	}
	data := f["queue-limit"]
	if data == nil {
		return nil
	}
	if json.Unmarshal(data, &cfg) != nil && json.Unmarshal(data, &cfg.Limit) != nil {
		return invalid
	}
	return traffic.StoreQueueConfig(context.Background(), db, cfg)
}
func (l layout) capture() (image, error) {
	im := image{Files: files{}, Revisions: revisions{}}
	for _, area := range []string{"agent", "etc"} {
		if err := collect(&im, area, l.dirs[area]); err != nil {
			return image{}, err
		}
	}
	j, err := parseJournal(im.Files["agent/journal.json"])
	if err != nil {
		return image{}, err
	}
	im.Revisions["Активные правила"] = j.Revision
	im.Revisions["XDP"] = j.XDP
	if err = l.panel(&im, false); err != nil {
		return image{}, err
	}
	if err = l.queue(im.Files, false); err != nil {
		return image{}, err
	}
	if err = l.proxyFiles(im.Files, "read"); err != nil {
		return image{}, err
	}
	if err = l.check(im.Files); err != nil {
		return image{}, err
	}
	live, err := readFile(filepath.Join(l.dirs["agent"], "journal.json"), journalformat.MaxBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return image{}, err
	}
	if !bytes.Equal(live, im.Files["agent/journal.json"]) {
		return image{}, errors.New("состояние агента изменилось во время копирования, повторите")
	}
	return im, nil
}
func (l layout) check(f files) error {
	if err := l.proxyFiles(f, "check"); err != nil {
		return err
	}
	for _, name := range []string{"panel/gfw.db", "panel/pki/pki.db", "panel/pki/device.key", "panel/identity/identity.db", "panel/identity/secrets/device.key", "panel/identity/secrets/identity-key", "panel/admin.token", "etc/gfw/agent.env", "etc/gfw/vpn-auth.key", "etc/gfw/tls/server.crt", "etc/gfw/tls/server.key"} {
		if len(f[name]) == 0 {
			return invalid
		}
	}
	env, err := readFile(filepath.Join(l.dirs["etc"], "gfw/agent.env"), 65536)
	if err != nil {
		return err
	}
	if !bytes.Equal(env, f["etc/gfw/agent.env"]) {
		return errors.New("привязка LAN или параметры агента отличаются. Сверьте agent.env на обоих узлах")
	}
	target, err := parseJournal(f["agent/journal.json"])
	if err != nil {
		return err
	}
	live, err := readFile(filepath.Join(l.dirs["agent"], "journal.json"), journalformat.MaxBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	current, err := parseJournal(live)
	if err != nil {
		return err
	}
	if len(current.Safety) > 0 && len(target.Safety) > 0 && !bytes.Equal(bytes.TrimSpace(current.Safety), bytes.TrimSpace(target.Safety)) {
		return errors.New("в копии другая привязка LAN или порт управления")
	}
	if len(current.Confirmed) > 0 && len(target.Confirmed) == 0 {
		return errors.New("нельзя заменить действующий firewall пустой политикой")
	}
	if current.Backend != "" && target.Backend != "" && current.Backend != target.Backend {
		return errors.New("различаются сетевые подсистемы")
	}
	return nil
}
func (l layout) apply(f files, previous []byte, undo bool) error {
	if err := l.panel(&image{Files: f, Undo: undo}, true); err != nil {
		return err
	}
	if err := install(f, "etc", l.dirs["etc"], l.group); err != nil {
		return err
	}
	if err := install(f, "agent", l.dirs["agent"], -1); err != nil {
		return err
	}
	mode := "write"
	if undo {
		mode = "undo"
	}
	if err := l.proxyFiles(f, mode); err != nil {
		return err
	}
	if err := l.queue(f, true); err != nil {
		return err
	}
	if len(previous) == 0 {
		previous = []byte("{}")
	}
	return atomic(filepath.Join(l.dirs["agent"], "restore-from.json"), previous, -1)
}

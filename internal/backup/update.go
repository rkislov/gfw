package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The update worker holds the exclusive lock through confirmation. A restore
// already in progress is visible in the durable journal before releasing LOCK_SH.
func lockDirectory(dir string, exclusive bool) (*os.File, error) {
	guard, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if e = unix.Flock(int(guard.Fd()), how|unix.LOCK_NB); e != nil {
		guard.Close()
		return nil, e
	}
	return guard, nil
}
func LockUpdate() (*os.File, error) {
	f, e := lockDirectory("/var/lib/gfw-backup", true)
	if e != nil {
		return nil, errors.New("служба резервирования занята или недоступна")
	}
	m, e := systemManager()
	if e != nil || m.Pending != nil {
		f.Close()
		return nil, errors.New("проверьте журнал и завершите восстановление конфигурации")
	}
	return f, nil
}

// Called only after gfwd, the agent and the backup worker have stopped.
func BeforeUpdate(dir, actor, password string) (string, error) {
	m, e := systemManager()
	if e != nil {
		return "", e
	}
	return m.checkpoint(dir, actor, password)
}
func (m *manager) checkpoint(dir, actor, password string) (string, error) {
	if m.Pending != nil {
		return "", errors.New("завершите восстановление")
	}
	k, e := derive(password, nil)
	if e != nil {
		return "", e
	}
	if e = m.create("update", actor, k); e != nil {
		return "", e
	}
	id := m.Entries[0].ID
	data, e := json.Marshal(k)
	if e != nil {
		return "", e
	}
	if e = atomic(filepath.Join(dir, "undo.key"), data, -1); e != nil {
		return "", e
	}
	_, e = m.readCheckpoint(dir, id)
	return id, e
}
func (m *manager) readCheckpoint(dir, id string) (files, error) {
	data, e := readFile(filepath.Join(dir, "undo.key"), 1024)
	if e != nil {
		return nil, e
	}
	var k key
	if json.Unmarshal(data, &k) != nil {
		return nil, invalid
	}
	raw, e := m.load(id)
	if e != nil {
		return nil, e
	}
	return unseal(raw, "", &k, m.trust[0])
}
func UndoUpdate(dir, id string) error {
	m, e := systemManager()
	if e != nil {
		return e
	}
	target, e := m.readCheckpoint(dir, id)
	if e != nil {
		return e
	}
	live, e := readFile(filepath.Join(m.layout.dirs["agent"], "journal.json"), 96<<20)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	return m.layout.apply(target, live, true)
}

package backup

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type Entry struct {
	ID        string    `json:"id"`
	Created   time.Time `json:"created"`
	Kind      string    `json:"kind"`
	Bytes     int       `json:"bytes"`
	Revisions revisions `json:"revisions"`
}
type Schedule struct {
	Minutes int       `json:"minutes"`
	Keep    int       `json:"keep"`
	Changes bool      `json:"changes"`
	Next    time.Time `json:"next"`
}
type Event struct {
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	ID     string    `json:"id"`
}
type Pending struct {
	ID       string    `json:"id"`
	Source   string    `json:"source"`
	Deadline time.Time `json:"deadline"`
	Phase    string    `json:"phase"`
}
type View struct {
	Schedule  Schedule `json:"schedule"`
	Entries   []Entry  `json:"entries"`
	History   []Event  `json:"history"`
	Pending   *Pending `json:"pending"`
	LastError string   `json:"last_error"`
	PublicKey string   `json:"public_key"`
}
type state struct {
	View
	Automatic *key
	Undo      *key
	Changed   time.Time
}
type manager struct {
	sync.Mutex
	state
	dir      string
	signing  ed25519.PrivateKey
	trust    []ed25519.PublicKey
	layout   layout
	now      func() time.Time
	services func(string) error
	ready    func() bool
}

func open(dir string, l layout) (*manager, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("для копий нужен закрытый каталог 0700")
	}
	m := &manager{dir: dir, layout: l, now: time.Now}
	m.Schedule.Keep = 10
	data, err := readFile(m.path("state.json"), 2<<20)
	if err == nil {
		if err = json.Unmarshal(data, &m.state); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	seed, err := readFile(m.path("signing.key"), 32)
	if errors.Is(err, fs.ErrNotExist) && len(m.Entries) == 0 && m.Pending == nil {
		seed = random(32)
		err = atomic(m.path("signing.key"), seed, -1)
	}
	if err != nil || len(seed) != 32 {
		return nil, errors.New("недоступен ключ подписи резервных копий")
	}
	m.signing = ed25519.NewKeyFromSeed(seed)
	pub := m.signing.Public().(ed25519.PublicKey)
	m.PublicKey = hex.EncodeToString(pub)
	m.trust = []ed25519.PublicKey{pub}
	trusted, e := readFile(filepath.Join(l.dirs["etc"], "gfw/backup-trusted.pub"), 256)
	if e == nil {
		other, err := hex.DecodeString(strings.TrimSpace(string(trusted)))
		if err != nil || len(other) != ed25519.PublicKeySize {
			return nil, errors.New("неверный открытый ключ переноса")
		}
		m.trust = append(m.trust, other)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return nil, e
	}
	return m, nil
}
func (m *manager) path(base string) string { return filepath.Join(m.dir, base) }

// Persist intent before touching live files. The undo key is never part of View.
func (m *manager) commit(next state) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = atomic(m.path("state.json"), data, -1); err != nil {
		return err
	}
	m.state = next
	return nil
}
func (s *state) event(now time.Time, action, actor, id string) {
	s.History = append([]Event{{now, action, actor, id}}, s.History...)
	if len(s.History) > 200 {
		s.History = s.History[:200]
	}
}
func (m *manager) setSchedule(c Schedule, pass, actor string) error {
	if c.Minutes != 0 && (c.Minutes < 15 || c.Minutes > 10080) || c.Keep < 1 || c.Keep > 60 {
		return errors.New("интервал 15–10080 минут, хранение 1–60 копий")
	}
	s := m.state
	c.Next = time.Time{}
	if c.Minutes > 0 || c.Changes {
		if pass != "" {
			k, e := derive(pass, nil)
			if e != nil {
				return e
			}
			s.Automatic = &k
		}
		if s.Automatic == nil {
			return errors.New("задайте пароль для автоматических копий")
		}
		if c.Minutes > 0 {
			c.Next = m.now().Add(time.Duration(c.Minutes) * time.Minute)
		}
	} else {
		s.Automatic = nil
	}
	s.Schedule = c
	s.Changed = time.Time{}
	if c.Changes {
		s.Changed = m.now()
	}
	s.event(m.now(), "Расписание изменено", actor, "")
	return m.commit(s)
}
func (m *manager) find(id string) (Entry, error) {
	for _, e := range m.Entries {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, errors.New("копия не найдена")
}
func (m *manager) load(id string) ([]byte, error) {
	if _, err := m.find(id); err != nil {
		return nil, err
	}
	return readFile(m.path(id+".gfw"), MaxArchive)
}
func (m *manager) remove(id, actor string) error {
	if _, e := m.find(id); e != nil {
		return e
	}
	s := m.state
	s.Entries = slices.DeleteFunc(slices.Clone(s.Entries), func(e Entry) bool { return e.ID == id })
	s.event(m.now(), "Копия удалена", actor, id)
	if err := m.commit(s); err != nil {
		return err
	}
	return os.Remove(m.path(id + ".gfw"))
}
func space(dir string, needed int) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return err
	}
	if uint64(st.Bavail)*uint64(st.Bsize) < uint64(needed)+(128<<20) {
		return errors.New("недостаточно места для копии и резерва в 128 МиБ")
	}
	return nil
}
func (m *manager) save(kind, actor string, raw []byte, rev revisions) error {
	auto := kind == "schedule" || kind == "change"
	if !auto && len(m.Entries) >= 120 {
		return errors.New("удалите старые копии")
	}
	now := m.now()
	entry := Entry{id(), now, kind, len(raw), rev}
	file := m.path(entry.ID + ".gfw")
	if e := space(m.dir, len(raw)); e != nil {
		return e
	}
	if e := atomic(file, raw, -1); e != nil {
		return e
	}
	s := m.state
	s.Entries = append([]Entry{entry}, s.Entries...)
	var expired []string
	if auto {
		count := 0
		s.Entries = slices.DeleteFunc(s.Entries, func(e Entry) bool {
			if e.Kind != "schedule" && e.Kind != "change" {
				return false
			}
			count++
			if count <= s.Schedule.Keep {
				return false
			}
			expired = append(expired, e.ID)
			return true
		})
		if s.Schedule.Minutes > 0 && !now.Before(s.Schedule.Next) {
			s.Schedule.Next = now.Add(time.Duration(s.Schedule.Minutes) * time.Minute)
		}
		s.Changed = time.Time{}
		s.LastError = ""
	}
	s.event(now, "Копия сохранена", actor, entry.ID)
	if e := m.commit(s); e != nil {
		os.Remove(file)
		return e
	}
	for _, old := range expired {
		if e := os.Remove(m.path(old + ".gfw")); e != nil {
			slog.Error("backup cleanup", "error", e)
		}
	}
	return nil
}
func (m *manager) create(kind, actor string, k key) error {
	im, err := m.layout.capture()
	if err != nil {
		return err
	}
	im.Files["revisions.json"], err = json.Marshal(im.Revisions)
	if err != nil {
		return err
	}
	raw, err := seal(im.Files, k, m.signing)
	if err != nil {
		return err
	}
	return m.save(kind, actor, raw, im.Revisions)
}
func (m *manager) tick() error {
	m.Lock()
	defer m.Unlock()
	now := m.now()
	if p := m.Pending; p != nil {
		if p.Phase == "stopping" && now.Before(p.Deadline) {
			return nil
		}
		if p.Phase != "pending" || !now.Before(p.Deadline) {
			return m.rollback("watchdog")
		}
		return nil
	}
	if m.Automatic == nil {
		return nil
	}
	guard, lockErr := lockDirectory(m.dir, false)
	if lockErr != nil {
		return nil
	}
	defer guard.Close()
	kind := "schedule"
	if m.Schedule.Minutes == 0 || now.Before(m.Schedule.Next) {
		if !m.Schedule.Changes || m.Changed.IsZero() || now.Before(m.Changed) {
			return nil
		}
		kind = "change"
	}
	if e := m.create(kind, "scheduler", *m.Automatic); e != nil {
		s := m.state
		s.LastError = "Не удалось создать копию. Проверьте незавершённые изменения и свободное место"
		if kind == "schedule" {
			s.Schedule.Next = now.Add(5 * time.Minute)
		} else {
			s.Changed = now.Add(5 * time.Minute)
		}
		s.event(now, "Ошибка резервирования", "scheduler", "")
		return errors.Join(e, m.commit(s))
	}
	return nil
}
func (m *manager) restore(source, actor, password string, seconds int) (func(), error) {
	if seconds < 60 || seconds > 900 {
		return nil, errors.New("срок подтверждения от 60 до 900 секунд")
	}
	target, err := m.verified(source, password)
	if err != nil {
		return nil, err
	}
	// Check destinations while the running configuration is still available.
	if err = m.restoreSpace(target, space); err != nil {
		return nil, err
	}
	p := Pending{ID: id(), Source: source, Phase: "stopping", Deadline: m.now().Add(10 * time.Second)}
	s := m.state
	s.Pending = &p
	s.event(m.now(), "Запрошено восстановление", actor, source)
	if err = m.commit(s); err != nil {
		return nil, err
	}
	// Release the HTTP caller before stopping gfwd. Only this process controls the timer.
	return func() {
		m.Lock()
		defer m.Unlock()
		if m.Pending == nil || m.Pending.ID != p.ID {
			return
		}
		if err := m.activate(target, seconds); err != nil {
			slog.Error("restore failed", "error", err)
			if e := m.rollback("watchdog"); e != nil {
				slog.Error("restore rollback", "error", e)
			}
		}
	}, nil
}

// This is an early lower bound. After capture, activate checks the exact
// size of the undo archive as well. The backup may be on a separate mount.
func (m *manager) restoreSpace(target files, check func(string, int) error) error {
	sizes := map[string]int{m.dir: 0}
	for name, data := range target {
		area, _, _ := strings.Cut(name, "/")
		if area == "plugins" {
			area = strings.TrimSuffix(strings.TrimPrefix(name, "plugins/"), ".json")
		}
		dir := m.layout.dirs[area]
		if area == "panel" && dir == "" {
			dir = panelDir
		}
		if dir != "" {
			sizes[dir] += len(data)
		}
	}
	for dir, n := range sizes {
		if err := check(dir, n); err != nil {
			return fmt.Errorf("проверка места перед восстановлением: %w", err)
		}
	}
	return nil
}

func (m *manager) activate(target files, seconds int) error {
	if err := m.services("stop"); err != nil {
		return err
	}
	before, err := m.layout.capture()
	if err != nil {
		return err
	}
	if err = m.layout.check(target); err != nil {
		return err
	}
	k := key{random(16), random(32)}
	undo, err := seal(before.Files, k, m.signing)
	if err != nil {
		return err
	}
	needed := len(undo)
	for _, b := range target {
		needed += len(b)
	}
	for _, b := range before.Files {
		needed += len(b)
	}
	if err = space(m.dir, needed); err != nil {
		return err
	}
	if err = atomic(m.path("undo.gfw"), undo, -1); err != nil {
		return err
	}
	// Check the durable image before replacing any live files.
	saved, err := readFile(m.path("undo.gfw"), MaxArchive)
	if err != nil {
		return err
	}
	if _, err = unseal(saved, "", &k, m.trust[0]); err != nil {
		return fmt.Errorf("verify undo: %w", err)
	}
	s := m.state
	p := *s.Pending
	p.Phase = "applying"
	s.Pending = &p
	s.Undo = &k
	if err = m.commit(s); err != nil {
		return err
	}
	if err = m.layout.apply(target, before.Files["agent/journal.json"], false); err != nil {
		return err
	}
	if err = m.services("start"); err != nil {
		return err
	}
	s = m.state
	waiting := *s.Pending
	waiting.Phase = "pending"
	waiting.Deadline = m.now().Add(time.Duration(seconds) * time.Second)
	s.Pending = &waiting
	return m.commit(s)
}
func (m *manager) finish(action, actor string) error {
	s := m.state
	s.event(m.now(), action, actor, s.Pending.Source)
	s.Pending = nil
	s.Undo = nil
	if err := m.commit(s); err != nil {
		return err
	}
	if err := os.Remove(m.path("undo.gfw")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("undo cleanup", "error", err)
	}
	return nil
}
func (m *manager) confirm(id, actor string) error {
	p := m.Pending
	if p == nil || p.ID != id || p.Phase != "pending" || !m.now().Before(p.Deadline) {
		return errors.New("восстановление не ожидает подтверждения или срок истёк")
	}
	if !m.ready() {
		return errors.New("агент ещё не восстановил конфигурацию")
	}
	return m.finish("Восстановление подтверждено", actor)
}
func (m *manager) rollback(actor string) error {
	if m.Pending == nil {
		return nil
	}
	if m.Undo != nil {
		s := m.state
		p := *s.Pending
		p.Phase = "rollback"
		s.Pending = &p
		if e := m.commit(s); e != nil {
			// A previous durable marker already requires recovery on restart.
			slog.Error("cannot update rollback phase", "error", e)
			m.Pending = &p
		}
		// Keep the current panel and agent available if the undo image
		// cannot be read or authenticated. Leave the marker for retry.
		data, e := readFile(m.path("undo.gfw"), MaxArchive)
		if e != nil {
			return e
		}
		previous, e := unseal(data, "", m.Undo, m.trust[0])
		if e != nil {
			return fmt.Errorf("undo: %w", e)
		}
		if e := m.services("stop"); e != nil {
			return e
		}
		live, e := readFile(filepath.Join(m.layout.dirs["agent"], "journal.json"), 96<<20)
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return e
		}
		if e = m.layout.apply(previous, live, true); e != nil {
			return e
		}
	}
	if e := m.services("start"); e != nil {
		return e
	}
	return m.finish("Выполнен откат", actor)
}

func (m *manager) verified(source, password string) (files, error) {
	raw, err := m.load(source)
	if err != nil {
		return nil, err
	}
	target, err := unseal(raw, password, nil, m.trust...)
	if err != nil {
		return nil, err
	}
	if err = m.layout.check(target); err != nil {
		return nil, err
	}
	return target, nil
}

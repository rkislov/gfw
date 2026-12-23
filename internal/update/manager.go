package update

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type host interface {
	current() (Platform, error)
	prepare(github, Platform, Candidate) (Candidate, error)
	lock() (io.Closer, error)
	services(string) error
	snapshot(string, string) (string, error)
	install(Candidate, bool) error
	restore(string) error
	ready(Candidate) bool
}
type transaction struct {
	ID       string    `json:"id"`
	Phase    string    `json:"phase"`
	Previous Candidate `json:"previous"`
	Next     Candidate `json:"next"`
	Backup   string    `json:"backup"`
	Deadline time.Time `json:"deadline"`
}
type event struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Message string    `json:"message"`
	Version string    `json:"version"`
}
type state struct {
	Channel string       `json:"channel"`
	History []event      `json:"history"`
	Pending *transaction `json:"pending"`
}
type progress struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Total int64  `json:"total"`
	Retry int    `json:"retry"`
}
type view struct {
	Progress *progress `json:"progress,omitempty"`
	state
	Current   Platform   `json:"current"`
	Candidate *Candidate `json:"candidate"`
	Checked   time.Time  `json:"checked"`
	Error     string     `json:"error"`
}
type manager struct {
	sync.Mutex
	view
	dir, run   string
	gh         github
	host       host
	guard      io.Closer
	pluginTask serviceTask
	now        func() time.Time
	restart    func()
}

func open(dir, run string, h host, g github) (*manager, error) {
	m := &manager{dir: dir, run: run, host: h, gh: g, now: time.Now}
	m.Channel = "stable"
	b, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e == nil {
		if e = json.Unmarshal(b, &m.state); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	// An interrupted install is never implicitly accepted, even after reboot.
	if m.Pending != nil {
		if m.Pending.Phase != "download" {
			if e = m.lock(); e != nil {
				return nil, e
			}
		}
		if e = m.rollback("watchdog", "Обновление прервано"); e != nil {
			// Do not remove the recovery key on a failed retry.
			if m.guard != nil {
				m.guard.Close()
			}
			return nil, e
		}
	} else {
		m.unlock()
	}
	m.Current, e = h.current()
	if e != nil {
		return nil, e
	}
	return m, nil
}
func (m *manager) lock() error {
	g, e := m.host.lock()
	if e != nil {
		return e
	}
	if e = atomic(filepath.Join(m.run, "locked"), []byte("1")); e != nil {
		g.Close()
		return e
	}
	m.guard = g
	return nil
}
func (m *manager) unlock() {
	for _, f := range []string{filepath.Join(m.dir, "undo.key"), filepath.Join(m.run, "locked")} {
		if e := os.Remove(f); e != nil && !os.IsNotExist(e) {
			slog.Error("update cleanup", "error", e)
		}
	}
	if m.guard != nil {
		m.guard.Close()
		m.guard = nil
	}
}
func (m *manager) persist(s state) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = atomic(filepath.Join(m.dir, "state.json"), b); e != nil {
		return e
	}
	m.state = s
	return nil
}
func (m *manager) transition(p *transaction, actor, msg string) error {
	s := m.state
	if msg != "" {
		v := m.Current.Version
		if p != nil {
			v = p.Next.Version
		} else if s.Pending != nil {
			v = s.Pending.Next.Version
		}
		s.History = append([]event{{m.now(), actor, msg, v}}, s.History...)
		if len(s.History) > 100 {
			s.History = s.History[:100]
		}
	}
	if p != nil {
		copy := *p
		p = &copy
	}
	s.Pending = p
	return m.persist(s)
}
func (m *manager) finish(actor, msg string) error {
	p := m.Pending
	if e := m.transition(nil, actor, msg); e != nil {
		return e
	}
	m.unlock()
	for _, c := range []Candidate{p.Previous, p.Next} {
		if c.Name != "" {
			_ = os.Remove(filepath.Join(m.dir, c.Name))
		}
	}
	m.Candidate = nil
	m.Checked = time.Time{}
	return nil
}
func (m *manager) check(ctx context.Context, channel string) error {
	if channel != "preview" && channel != "stable" {
		return errors.New("неизвестный канал")
	}
	if m.Pending != nil {
		return errors.New("дождитесь завершения обновления")
	}
	s := m.state
	s.Channel = channel
	if e := m.persist(s); e != nil {
		return e
	}
	m.Candidate = nil
	m.Checked = time.Time{}
	m.Error = ""
	c, e := m.gh.check(ctx, channel, m.Current)
	if e != nil {
		m.Error = e.Error()
		return e
	}
	m.Candidate = c
	m.Checked = m.now()
	return nil
}
func (m *manager) begin(in request, actor string) error {
	if m.Pending != nil {
		return errors.New("уже выполняется обновление")
	}
	if m.Candidate == nil || m.Candidate.SHA != in.SHA || m.Candidate.Version != in.Version || in.Channel != m.Channel || m.now().Sub(m.Checked) > 15*time.Minute {
		return errors.New("повторите проверку выпуска")
	}
	if in.Seconds < 60 || in.Seconds > 900 || len(in.Password) < 12 || len(in.Password) > 512 || strings.TrimSpace(in.Password) == "" {
		return errors.New("пароль 12–512 байт, срок подтверждения 60–900 секунд")
	}
	var id [16]byte
	rand.Read(id[:])
	p := transaction{ID: hex.EncodeToString(id[:]), Phase: "download", Next: *m.Candidate}
	p.Next.Notes = ""
	p.Previous = Candidate{Version: m.Current.Version, Name: m.Current.name(m.Current.Version)}
	if e := m.transition(&p, actor, "Начата загрузка пакетов"); e != nil {
		return e
	}
	m.Error = ""
	go m.apply(p, actor, in.Password, in.Seconds)
	return nil
}

// Network I/O runs before taking the backup lease or stopping any service.
func (m *manager) apply(p transaction, actor, password string, seconds int) {
	m.Lock()
	current := m.Current
	m.Unlock()
	gh := m.gh
	gh.report = func(v progress) {
		m.Lock()
		m.Progress = &v
		m.Unlock()
	}
	previous, e := m.host.prepare(gh, current, p.Next)
	m.Lock()
	defer m.Unlock()
	m.Progress = nil
	if e == nil {
		p.Previous = previous
		e = m.activate(p, actor, password, seconds)
	}
	if e != nil {
		m.Error = e.Error()
		slog.Error("update failed", "error", e)
		if err := m.rollback("watchdog", m.Error); err != nil {
			slog.Error("rollback failed", "error", err)
			m.restart()
		}
	}
}
func (m *manager) activate(p transaction, actor, password string, seconds int) error {
	if e := m.lock(); e != nil {
		return e
	}
	current, e := m.host.current()
	if e != nil || m.Current != current {
		return errors.New("установленная версия изменилась во время загрузки")
	}
	p.Phase = "stopping"
	if e = m.transition(&p, actor, "Пакеты проверены"); e != nil {
		return e
	}
	if e = m.host.services("stop"); e != nil {
		return e
	}
	p.Backup, e = m.host.snapshot(actor, password)
	if e != nil {
		return fmt.Errorf("не удалось сохранить конфигурацию: %w", e)
	}
	p.Phase = "installing"
	if e = m.transition(&p, actor, "Копия сохранена · "+p.Backup); e != nil {
		return e
	}
	if e = m.host.install(p.Next, false); e != nil {
		return e
	}
	if e = m.host.services("start"); e != nil {
		return e
	}
	p.Phase = "pending"
	p.Deadline = m.now().Add(time.Duration(seconds) * time.Second)
	if e = m.transition(&p, actor, "Ожидание подтверждения доступа"); e != nil {
		return e
	}
	m.Current.Version = p.Next.Version
	m.Current.Build = "1"
	return nil
}
func (m *manager) rollback(actor, reason string) error {
	p := m.Pending
	if p == nil {
		return nil
	}
	if p.Phase != "download" {
		if p.Phase != "stopping" {
			if e := m.host.services("stop"); e != nil {
				return e
			}
			if e := m.host.install(p.Previous, true); e != nil {
				return e
			}
			if e := m.host.restore(p.Backup); e != nil {
				return e
			}
			reason += ". Возвращена версия " + p.Previous.Version
		}
		if e := m.host.services("start"); e != nil {
			return e
		}
		current, e := m.host.current()
		if e != nil {
			return e
		}
		m.Current = current
	}
	return m.finish(actor, reason)
}
func (m *manager) decide(id, actor string, confirm bool) error {
	p := m.Pending
	if p == nil || p.ID != id || p.Phase != "pending" {
		return errors.New("нет такого обновления для подтверждения")
	}
	if confirm {
		if !m.now().Before(p.Deadline) || !m.host.ready(p.Next) || !m.now().Before(p.Deadline) {
			return errors.New("истёк срок или службы ещё не готовы")
		}
		if e := m.finish(actor, "Доступ подтверждён"); e != nil {
			return e
		}
		m.restart()
		return nil
	}
	q := *p
	q.Phase = "rollback"
	return m.transition(&q, actor, "Запрошен откат")
}
func (m *manager) tick() error {
	m.Lock()
	defer m.Unlock()
	p := m.Pending
	if p != nil && p.Phase == "rollback" {
		return m.rollback("watchdog", "Откат по запросу")
	}
	if p != nil && p.Phase == "pending" && !m.now().Before(p.Deadline) {
		return m.rollback("watchdog", "Доступ не подтверждён")
	}
	return nil
}

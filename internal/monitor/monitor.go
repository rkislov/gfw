// Package monitor tracks transitions, recovery budgets and pending alerts.
// State and credentials share one atomic encrypted snapshot.
package monitor

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/vpncred"
)

type Check struct {
	NIC      *NIC      `json:"nic,omitempty"`
	Delta    *NICDelta `json:"nic_delta,omitempty"`
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	State    string    `json:"state"`
	Detail   string    `json:"detail"`
	Revision int64     `json:"revision,omitempty"`
	Restart  bool      `json:"restart,omitempty"`
	Counter  *uint64   `json:"counter,omitempty"`
}

func Probe(id, name string, enabled, healthy bool, detail string) Check {
	c := Check{ID: id, Name: name, State: "ok", Detail: detail}
	if !enabled {
		c.State = "off"
		c.Detail = ""
	} else if !healthy {
		c.State = "error"
	}
	return c
}
func Loss(id, name string, n uint64) Check {
	c := Probe(id, name, true, true, fmt.Sprintf("Счётчик потерь · %d", n))
	c.Counter = &n
	return c
}

type Event struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Name   string    `json:"name"`
	Detail string    `json:"detail"`
}
type Job struct {
	Event        Event
	Channel      string
	Tries        int
	Next         time.Time
	SIEMRevision int64
}
type record struct {
	Open     bool
	Bad      int
	Attempts []time.Time
}
type snapshot struct {
	WANLast  int64
	Config   Config
	Records  map[string]record
	Seq      int64
	Events   []Event
	Queue    []Job
	Dropped  int
	Delivery map[string]string
}
type View struct {
	Settings    Config            `json:"settings"`
	Checked     time.Time         `json:"checked"`
	Checks      []Check           `json:"checks"`
	Events      []Event           `json:"events"`
	Queued      int               `json:"queued"`
	Dropped     int               `json:"dropped"`
	Delivery    map[string]string `json:"delivery"`
	HasToken    bool              `json:"has_token"`
	HasPassword bool              `json:"has_password"`
}
type Monitor struct {
	mu    sync.Mutex
	vault *vpncred.Vault
	snapshot
	checks  []Check
	checked time.Time
}

func Open(root string) (*Monitor, error) {
	v, err := vpncred.OpenVault(root)
	if err != nil {
		return nil, err
	}
	m := &Monitor{vault: v}
	err = v.Get("monitor", &m.snapshot)
	if errors.Is(err, fs.ErrNotExist) {
		m.snapshot = snapshot{Config: Config{Revision: 1, SMTPMode: "starttls", CertDays: 14, QueuePercent: 80}, Records: map[string]record{}, Delivery: map[string]string{}}
	} else if err != nil {
		return nil, err
	}
	return m, nil
}
func (m *Monitor) View() View {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.Config
	v := View{HasToken: c.Token != "", HasPassword: c.Password != "", Checked: m.checked, Checks: slices.Clone(m.checks), Events: slices.Clone(m.Events), Queued: len(m.Queue), Dropped: m.Dropped, Delivery: map[string]string{}}
	for k, s := range m.Delivery {
		v.Delivery[k] = s
	}
	c.Token, c.Password = "", ""
	v.Settings = c
	return v
}

var ErrConflict = errors.New("настройки уже изменены, обновите страницу")

func (m *Monitor) Save(c Config, clearToken, clearPassword bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.Revision != m.Config.Revision {
		return ErrConflict
	}
	if clearToken {
		c.Token = ""
	} else if c.Token == "" {
		c.Token = m.Config.Token
	}
	if clearPassword {
		c.Password = ""
	} else if c.Password == "" {
		if m.Config.Password != "" && (c.SMTP != m.Config.SMTP || c.User != m.Config.User || c.SMTPMode != m.Config.SMTPMode) {
			return errors.New("при смене SMTP укажите пароль заново или удалите сохранённый")
		}
		c.Password = m.Config.Password
	}
	if err := c.Validate(); err != nil {
		return err
	}
	c.Revision++
	next := m.snapshot
	next.Config = c
	// Never reroute queued events to a newly configured recipient.
	next.Queue = nil
	next.Delivery = map[string]string{}
	for _, ch := range Channels() {
		if !c.Enabled(ch) || !c.sameTarget(m.Config, ch) {
			continue
		}
		next.Delivery[ch] = m.Delivery[ch]
		for _, j := range m.Queue {
			if j.Channel == ch {
				next.Queue = append(next.Queue, j)
			}
		}
	}
	next.Dropped += len(m.Queue) - len(next.Queue)
	if err := m.vault.Put("monitor", next); err != nil {
		return errors.New("не удалось сохранить настройки мониторинга")
	}
	m.snapshot = next
	return nil
}
func (m *Monitor) event(now time.Time, kind, name, detail string, siemRev int64, notify bool) {
	m.Seq++
	e := Event{m.Seq, now.UTC(), kind, name, detail}
	m.Events = append([]Event{e}, m.Events...)
	if len(m.Events) > 200 {
		m.Events = m.Events[:200]
	}
	if !notify {
		return
	}
	for _, ch := range Channels() {
		if !m.Config.Enabled(ch) {
			continue
		}
		if len(m.Queue) >= 512 {
			m.Dropped++
			continue
		}
		m.Queue = append(m.Queue, Job{Event: e, Channel: ch, Next: now, SIEMRevision: siemRev})
	}
}

// Observe persists a recovery reservation before the agent can be called.
// Two bad samples open an incident. Counter increases are already deltas.
func (m *Monitor) Observe(now time.Time, checks []Check, siemRev int64) ([]Check, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := m.snapshot
	m.Records = maps.Clone(before.Records)
	checks = slices.Clone(checks)
	prev := map[string]Check{}
	for _, c := range m.checks {
		prev[c.ID] = c
	}
	var actions []Check
	dirty := false
	for i := range checks {
		c := &checks[i]
		if c.NIC != nil {
			c.observeNIC(prev[c.ID].NIC)
		}
		if c.State == "unknown" || strings.HasPrefix(c.ID, "gateway/") {
			continue
		}
		if prev[c.ID].State != "error" && !m.Records[c.ID].Open {
			r := m.Records[c.ID]
			r.Bad = 0
			m.Records[c.ID] = r
		}
		if old := prev[c.ID]; c.Counter != nil && old.Counter != nil && *c.Counter > *old.Counter {
			c.State = "error"
			c.Detail = fmt.Sprintf("Потери за интервал · %d", *c.Counter-*old.Counter)
		}
		r := m.Records[c.ID]
		if c.State != "error" {
			if r.Open {
				if c.State == "off" {
					m.event(now, "disabled", c.Name, "Контроль отключён", siemRev, false)
				} else {
					m.event(now, "recovered", c.Name, "Работа восстановлена", siemRev, true)
				}
				dirty = true
			}
			r.Open = false
			r.Bad = 0
		} else {
			r.Bad = min(2, r.Bad+1)
			if c.Counter != nil || c.NIC != nil {
				r.Bad = 2
			}
			if r.Bad >= 2 && !r.Open {
				m.event(now, "incident", c.Name, c.Detail, siemRev, true)
				dirty = true
				r.Open = true
			}
			if r.Open && c.Restart && m.Config.Auto(c.ID) {
				for len(r.Attempts) > 0 && now.Sub(r.Attempts[0]) >= 15*time.Minute {
					r.Attempts = r.Attempts[1:]
				}
				if len(r.Attempts) >= 3 {
					c.Detail += " · Лимит перезапусков за 15 минут"
				} else if len(r.Attempts) == 0 || now.Sub(r.Attempts[len(r.Attempts)-1]) >= 2*time.Minute {
					r.Attempts = append(r.Attempts, now)
					actions = append(actions, *c)
					dirty = true
				}
			}
		}
		if r.Bad == 0 && len(r.Attempts) == 0 {
			delete(m.Records, c.ID)
		} else {
			m.Records[c.ID] = r
		}
	}
	if dirty {
		if err := m.vault.Put("monitor", m.snapshot); err != nil {
			m.snapshot = before
			return nil, err
		}
	}
	m.checked = now.UTC()
	m.checks = checks
	return actions, nil
}
func (m *Monitor) Result(c Check, manual, success bool, siemRev int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kind := "restart"
	detail := "Автоматический перезапуск"
	if manual {
		detail = "Ручной перезапуск"
	}
	if success {
		detail += " выполнен"
	} else {
		detail += " не удался"
		kind = "failed"
	}
	before := m.snapshot
	m.event(time.Now(), kind, c.Name, detail, siemRev, !success)
	if err := m.vault.Put("monitor", m.snapshot); err != nil {
		m.snapshot = before
		return err
	}
	return nil
}

// DeliveryConfig includes secrets. It is only for the outbound transports.
func (m *Monitor) DeliveryConfig() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Config
}

func (m *Monitor) Next(ch string, now time.Time) (Job, Config, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.Queue {
		if j.Channel == ch {
			return j, m.Config, !j.Next.After(now)
		}
	}
	return Job{}, Config{}, false
}
func (m *Monitor) Finish(j Job, now time.Time, success, obsolete bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, job := range m.Queue {
		if job.Channel != j.Channel || job.Event.ID != j.Event.ID {
			continue
		}
		if success {
			m.Delivery[j.Channel] = "Отправлено"
		} else {
			m.Delivery[j.Channel] = "Ошибка доставки"
		}
		if success || obsolete || job.Tries >= 4 {
			if !success {
				m.Dropped++
			}
			m.Queue = slices.Delete(m.Queue, i, i+1)
		} else {
			m.Queue[i].Next = now.Add(time.Minute << job.Tries)
			m.Queue[i].Tries++
			m.Delivery[j.Channel] = "Ошибка, ожидается повтор"
		}
		return m.vault.Put("monitor", m.snapshot)
	}
	return nil
}

func (m *Monitor) WANTransitions(events []Event, siemRev int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := m.snapshot
	for _, e := range events {
		if e.ID <= m.WANLast {
			continue
		}
		m.event(e.At, e.Kind, e.Name, e.Detail, siemRev, true)
		m.WANLast = e.ID
	}
	if before.WANLast == m.WANLast {
		return nil
	}
	if err := m.vault.Put("monitor", m.snapshot); err != nil {
		m.snapshot = before
		return err
	}
	return nil
}

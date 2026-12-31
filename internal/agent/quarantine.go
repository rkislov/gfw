package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/policy"
)

type Ban struct {
	IP     string    `json:"ip"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
	SID    int64     `json:"sid,omitempty"`
	Action string    `json:"action"`
}
type quarantineState struct {
	Active []Ban `json:"active"`
	Events []Ban `json:"events"`
}
type QuarantineView struct {
	Active  []Ban  `json:"active"`
	Events  []Ban  `json:"events"`
	Enabled bool   `json:"enabled"`
	Error   string `json:"error,omitempty"`
}
type BanRequest struct {
	IP     string `json:"ip"`
	Remove bool   `json:"remove"`
}

func (m *Manager) readBans() error {
	b, e := os.ReadFile(filepath.Join(filepath.Dir(m.disk.path), "quarantine.json"))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if len(b) > 1<<20 || json.Unmarshal(b, &m.bans) != nil || len(m.bans.Active) > 1024 || len(m.bans.Events) > 200 {
		return errors.New("повреждён журнал карантина")
	}
	return nil
}
func (q *quarantineState) log(b Ban, action string, now time.Time) {
	b.At = now
	b.Action = action
	q.Events = append(q.Events, b)
	if len(q.Events) > 200 {
		q.Events = q.Events[len(q.Events)-200:]
	}
}
func (q *quarantineState) change(in BanRequest, c policy.Quarantine, sid int64, now time.Time) error {
	ip, err := netip.ParseAddr(in.IP)
	if err != nil || (!in.Remove && !c.Accepts(ip)) {
		return errors.New("нужен внешний IP вне исключений")
	}
	index := slices.IndexFunc(q.Active, func(b Ban) bool { return b.IP == ip.String() })
	if in.Remove {
		if index < 0 {
			return errors.New("адрес не заблокирован")
		}
		q.log(q.Active[index], "removed", now)
		q.Active = slices.Delete(q.Active, index, index+1)
		return nil
	}
	if index >= 0 {
		return errors.New("адрес уже заблокирован")
	}
	if len(q.Active) >= 1024 {
		return errors.New("лимит карантина 1024 адреса")
	}
	b := Ban{IP: ip.String(), At: now, Until: now.Add(time.Duration(c.Minutes) * time.Minute), SID: sid, Action: "blocked"}
	q.Active = append(q.Active, b)
	q.log(b, "blocked", now)
	return nil
}
func (q *quarantineState) expire(c *policy.Quarantine, now time.Time) {
	q.Active = slices.DeleteFunc(q.Active, func(b Ban) bool {
		a, err := netip.ParseAddr(b.IP)
		if !b.Until.After(now) {
			q.log(b, "expired", now)
			return true
		}
		if c == nil || err != nil || !c.Accepts(a) {
			q.log(b, "excluded", now)
			return true
		}
		return false
	})
}
func (q *quarantineState) alert(cfg policy.Config, a ids.Alert, now, since time.Time) bool {
	c := cfg.Quarantine
	if c == nil || !c.Auto || a.SID <= 0 || a.Severity < 1 || a.Severity > c.Severity || !cfg.WANPort(a.IFace) {
		return false
	}
	at, e := time.Parse(time.RFC3339Nano, a.At)
	if e != nil || at.Before(since) || at.After(now) || now.Sub(at) > time.Minute {
		return false
	}
	return q.change(BanRequest{IP: a.Src}, *c, a.SID, now) == nil
}
func banRules(rows []Ban, now time.Time) (string, error) {
	var b strings.Builder
	b.WriteString("flush set inet gfw gfw_tmp4\nflush set inet gfw gfw_tmp6\n")
	for _, row := range rows {
		ip, e := netip.ParseAddr(row.IP)
		if e != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() {
			return "", errors.New("некорректный адрес карантина")
		}
		if !row.Until.After(now) {
			continue
		}
		version := 6
		if ip.Is4() {
			version = 4
		}
		seconds := min(86400, (row.Until.Sub(now)+time.Second-1)/time.Second)
		fmt.Fprintf(&b, "add element inet gfw gfw_tmp%d { %s timeout %ds }\n", version, ip, seconds)
	}
	return b.String(), nil
}
func (m *Manager) syncBans(q quarantineState, enabled bool, now time.Time) error {
	if enabled {
		n, ok := m.backend.(NFT)
		if !ok {
			return errors.New("нужен nftables")
		}
		text, e := banRules(q.Active, now)
		if e != nil {
			return e
		}
		if _, e = n.run(text, "-f", "-"); e != nil {
			return e
		}
	}
	if m.disk != nil {
		d := diskJournal{path: filepath.Join(filepath.Dir(m.disk.path), "quarantine.json")}
		raw, e := json.Marshal(q)
		if e != nil {
			return e
		}
		if e = d.write(raw); e != nil {
			m.banSync = false
			return e
		}
	}
	m.bans = q
	m.banSync = true
	return nil
}
func (m *Manager) maintainQuarantine() (err error) {
	if m.j.Pending != nil {
		return nil
	}
	defer func() {
		m.banError = ""
		if err != nil {
			m.banError = err.Error()
		}
	}()
	cfg := m.j.FirewallConfig
	var c *policy.Quarantine
	if cfg != nil {
		c = cfg.Quarantine
	}
	if c == nil || !c.Auto {
		m.banSince = time.Time{}
		m.banCursor = 0
	}
	if c == nil && len(m.bans.Active) == 0 {
		return nil
	}
	now := m.now().UTC()
	q := quarantineState{slices.Clone(m.bans.Active), slices.Clone(m.bans.Events)}
	q.expire(c, now)
	dirty := len(q.Active) != len(m.bans.Active) || !m.banSync
	cursor := m.banCursor
	var readErr error
	if c != nil && c.Auto {
		source, ok := m.ids.(interface {
			AlertsAfter(int64) ([]ids.Alert, error)
		})
		if !ok || !m.idsConfig().Enabled {
			readErr = errors.New("для автоблокировки включите Suricata на WAN")
		} else if m.banSince.IsZero() {
			rows, e := m.ids.Alerts(1, 0)
			readErr = e
			if e == nil {
				m.banSince = now
				if len(rows) > 0 {
					cursor = rows[0].ID
				}
			}
		} else {
			rows, e := source.AlertsAfter(cursor)
			readErr = e
			for _, a := range rows {
				cursor = max(cursor, a.ID)
				if a.IFace != m.safety.LANInterface && q.alert(*cfg, a, now, m.banSince) {
					dirty = true
				}
			}
		}
	}
	if dirty {
		if e := m.syncBans(q, c != nil, now); e != nil {
			return e
		}
	}
	m.banCursor = cursor
	return readErr
}
func registerQuarantine(mux *http.ServeMux, m *Manager) {
	if m == nil {
		return
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		var in BanRequest
		if r.Method == "POST" && jsonRequestLimit(w, r, &in, 512) != nil {
			jsonResponse(w, 400, map[string]string{"error": "проверьте IP"})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		cfg := m.j.FirewallConfig
		enabled := cfg != nil && cfg.Quarantine != nil && m.j.Pending == nil && !m.stopping
		if r.Method == "POST" {
			if !enabled {
				jsonResponse(w, 409, map[string]string{"error": "сначала подтвердите политику карантина"})
				return
			}
			now := m.now().UTC()
			q := quarantineState{slices.Clone(m.bans.Active), slices.Clone(m.bans.Events)}
			q.expire(cfg.Quarantine, now)
			if err := q.change(in, *cfg.Quarantine, 0, now); err != nil {
				jsonResponse(w, 422, map[string]string{"error": err.Error()})
				return
			}
			if err := m.syncBans(q, true, now); err != nil {
				jsonResponse(w, 503, map[string]string{"error": err.Error()})
				return
			}
		}
		jsonResponse(w, 200, QuarantineView{m.bans.Active, m.bans.Events, enabled, m.banError})
	}
	mux.HandleFunc("GET /v1/firewall/quarantine", handler)
	mux.HandleFunc("POST /v1/firewall/quarantine", handler)
}

// Reapply live deadlines in the same nft batch that replaces the policy.
// Never serialize relative timeouts in the rollback snapshot.
func (m *Manager) replaceFirewall(s Snapshot, c *policy.Config) error {
	if err := m.checkAuditWidth(s); err != nil {
		return err
	}
	m.banSync = false
	if handled, err := m.updateAuditRules(s, false); handled {
		return err
	}
	if _, ok := m.backend.(NFT); ok && s.Exists && c != nil && c.Quarantine != nil && len(m.bans.Active) > 0 {
		now := m.now().UTC()
		q := quarantineState{Active: slices.Clone(m.bans.Active)}
		q.expire(c.Quarantine, now)
		script, err := banRules(q.Active, now)
		if err != nil {
			return err
		}
		s.Rules += "\n" + script
	}
	return m.backend.Replace(s)
}

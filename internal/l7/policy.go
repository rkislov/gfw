package l7

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Groups are evaluated in declaration order. No L7 verdict grants L3/L4 access.
type Policy struct {
	Groups  []Group  `json:"groups"`
	Except  []string `json:"except,omitempty"`
	Unknown string   `json:"unknown"`
}
type Group struct {
	SDWAN        bool     `json:"sd_wan,omitempty"`
	QoS          uint16   `json:"qos,omitempty"`
	HostSuffixes []string `json:"host_suffixes,omitempty"`
	Name         string   `json:"name"`
	Apps         []string `json:"apps,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	Action       string   `json:"action"`
	Mbps         int      `json:"mbps,omitempty"`
}

var token = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_ .+()/&:-]{0,62}$`)

func ValidNames(names []string) bool {
	if len(names) > 256 {
		return false
	}
	for _, v := range names {
		if !token.MatchString(v) || strings.TrimSpace(v) != v || strings.EqualFold(v, "unknown") {
			return false
		}
	}
	return true
}
func (p Policy) Validate() error {
	if len(p.Groups) > 32 || len(p.Except) > 64 || p.Unknown != "log" && p.Unknown != "drop" {
		return errors.New("L7: до 32 групп, 64 исключений и действие для неизвестного трафика")
	}
	for _, s := range p.Except {
		a, e := netip.ParsePrefix(s)
		if e != nil || a.Masked() != a || a.Addr().Is4In6() || a.Bits() == 0 {
			return errors.New("L7: для исключения нужна сеть CIDR без битов хоста, кроме /0")
		}
	}
	names := map[string]bool{}
	for _, g := range p.Groups {
		if strings.TrimSpace(g.Name) == "" || len(g.Name) > 128 || strings.ContainsAny(g.Name, "\r\n\x00|") || names[g.Name] {
			return errors.New("L7: задайте уникальное имя группы до 128 байт")
		}
		names[g.Name] = true
		if g.Action == "drop" && g.SDWAN {
			return errors.New("L7: блокировка не использует SD-WAN")
		}
		if g.Action == "drop" && g.QoS != 0 {
			return errors.New("L7: блокировка не использует QoS")
		}
		if len(g.Apps)+len(g.Categories) == 0 || !ValidNames(g.Apps) || !ValidNames(g.Categories) {
			return errors.New("L7: проверьте названия приложений и категорий nDPI")
		}
		if !ValidHosts(g.HostSuffixes, g.Apps, g.Categories) {
			return errors.New("L7: для доменов укажите одну метку приложения без категорий и до 64 уникальных доменных имён")
		}
		if g.Action == "limit" {
			if g.Mbps < 1 || g.Mbps > 100000 {
				return errors.New("L7: лимит от 1 до 100000 Мбит/с")
			}
		} else if (g.Action != "log" && g.Action != "drop" && g.Action != "allow") || g.Mbps != 0 {
			return errors.New("L7: неизвестное действие или лишний лимит")
		}
	}
	return nil
}

type Binding struct {
	AuditTickets bool
	ID           string
	Revision     int64
	Policy       *Policy
}
type dispatch struct {
	Binding
	hosts  bool
	except []netip.Prefix
	limits []bucket
}

func prepare(b Binding) *dispatch {
	d := &dispatch{Binding: b, limits: make([]bucket, len(b.Policy.Groups))}
	for _, v := range b.Policy.Except {
		d.except = append(d.except, netip.MustParsePrefix(v))
	}
	for i, g := range b.Policy.Groups {
		d.hosts = d.hosts || len(g.HostSuffixes) > 0
		d.limits[i].rate = float64(g.Mbps) * 125000
	}
	return d
}
func (d *dispatch) exempt(src, dst string) bool {
	if len(d.except) == 0 {
		return false
	}
	a, _ := netip.ParseAddr(src)
	b, _ := netip.ParseAddr(dst)
	for _, p := range d.except {
		if p.Contains(a) || p.Contains(b) {
			return true
		}
	}
	return false
}
func matches(names []string, value string) bool {
	for _, s := range names {
		if strings.EqualFold(s, value) {
			return true
		}
	}
	return false
}

type decision struct {
	action, name string
	bucket       *bucket
	qos          uint16
	learn        bool
}

func (d *dispatch) decide(c Class) decision {
	return d.decideHost(&c, "")
}

func (d *dispatch) decideHost(c *Class, host string) decision {
	for i, g := range d.Policy.Groups {
		if len(g.HostSuffixes) > 0 {
			for _, suffix := range g.HostSuffixes {
				suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
				if host != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)) {
					if c.Master == "" && c.App != "Unknown" {
						c.Master = c.App
					}
					c.App = g.Apps[0]
					return decision{g.Action, g.Name, &d.limits[i], g.QoS, g.SDWAN}
				}
			}
			continue
		}
		if c.App == "Unknown" {
			continue
		}
		if matches(g.Apps, c.App) || matches(g.Apps, c.Master) || matches(g.Categories, c.Category) {
			return decision{g.Action, g.Name, &d.limits[i], g.QoS, g.SDWAN}
		}
	}
	if c.App == "Unknown" {
		return decision{action: d.Policy.Unknown}
	}
	return decision{action: "log"}
}

// Explain simulates classification of an already identified flow without charging the live bucket.
func (p Policy) Explain(src, dst, app, category, host string) (string, string, uint16) {
	if p.Validate() != nil {
		return "unknown", "", 0
	}
	d := prepare(Binding{Policy: &p})
	if d.exempt(src, dst) {
		return "except", "", 0
	}
	if app == "" && category == "" && host == "" {
		return "unknown", "", 0
	}
	if app == "" && category == "" {
		app = "Unknown"
	}
	c := Class{App: app, Category: category}
	v := d.decideHost(&c, dnsHost(host))
	return v.action, v.name, v.qos
}

// One shared bidirectional token bucket per group, independent of flow count.
type bucket struct {
	mu           sync.Mutex
	rate, tokens float64
	last         time.Time
}

func (b *bucket) take(n int, t time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	cap := max(65536, b.rate/10)
	if b.last.IsZero() {
		b.tokens = cap
		b.last = t
	}
	if t.After(b.last) {
		b.tokens = min(cap, b.tokens+t.Sub(b.last).Seconds()*b.rate)
		b.last = t
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

func (p *Policy) UsesSDWAN() bool {
	if p != nil {
		for _, g := range p.Groups {
			if g.SDWAN {
				return true
			}
		}
	}
	return false
}

// The temporary learn mark is consumed after IPS and before SNAT.
// Preserve a configured QoS class in the low bits.
func (d decision) packetMark() uint32 {
	if d.action == "drop" {
		return 0
	}
	if d.learn {
		return 0x4c380000 | uint32(d.qos)
	}
	if d.qos != 0 {
		return 0x4c370000 | uint32(d.qos)
	}
	return 0
}

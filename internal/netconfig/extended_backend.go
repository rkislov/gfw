package netconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

// ExtraSnapshot is persisted with the base network snapshot before any changes.
// Cards holds the actual pre-change settings, Defaults the pre-ownership values.
type ExtraSnapshot struct {
	KeepBase bool     `json:"keep_base,omitempty"`
	Before   Advanced `json:"before"`
	After    Advanced `json:"after"`
	Cards    []Card   `json:"cards,omitempty"`
	Defaults []Card   `json:"defaults,omitempty"`
}
type ExtendedBackend struct {
	Backend
	Host     Linux
	Defaults func() []Card
}

func (b ExtendedBackend) BackendName() string {
	if x, ok := b.Backend.(interface{ BackendName() string }); ok {
		return x.BackendName()
	}
	return "etcnet"
}
func (b ExtendedBackend) jobs(a Advanced) []daemon {
	jobs := a.daemons(b.BackendName() == "netplan")
	if a.NTP != nil {
		if unit := clockUnit(); unit != "" {
			for i, d := range jobs {
				if d.id == "ntp" {
					jobs[i] = daemon{id: "chrony", program: unit, args: clockDirectives(a.NTP)}
				}
			}
		}
	}
	return jobs
}
func findCard(cards []Card, name string) (Card, bool) {
	for _, v := range cards {
		if v.Interface == name {
			return v, true
		}
	}
	return Card{}, false
}
func parseCard(name string, data string) (Card, error) {
	values := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		key, raw, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v := strings.Fields(raw)
		if len(v) > 0 && (v[0] == "on" || v[0] == "off") {
			values[strings.TrimSpace(key)] = v[0] == "on"
		}
	}
	gro, a := values["generic-receive-offload"]
	gso, b := values["generic-segmentation-offload"]
	tso, c := values["tcp-segmentation-offload"]
	if !a || !b || !c {
		return Card{}, fmt.Errorf("%s: драйвер не сообщил GRO/GSO/TSO", name)
	}
	return Card{name, gro, gso, tso}, nil
}
func readCard(ctx context.Context, name string) (Card, error) {
	data, e := tool(ctx, "ethtool", "-k", name)
	if e != nil {
		return Card{}, e
	}
	return parseCard(name, string(data))
}
func writeCard(ctx context.Context, c Card) error {
	actual, e := readCard(ctx, c.Interface)
	if e != nil || actual == c {
		return e
	}
	args := []string{"-K", c.Interface}
	add := func(key string, value, prev bool) {
		if value != prev {
			v := "off"
			if value {
				v = "on"
			}
			args = append(args, key, v)
		}
	}
	add("gro", c.GRO, actual.GRO)
	add("gso", c.GSO, actual.GSO)
	add("tso", c.TSO, actual.TSO)
	if _, e = tool(ctx, "ethtool", args...); e != nil {
		return e
	}
	actual, e = readCard(ctx, c.Interface)
	if e != nil {
		return e
	}
	if actual != c {
		return fmt.Errorf("%s: драйвер отклонил параметры ускорения", c.Interface)
	}
	return nil
}
func (l Linux) permanent() (map[string]string, error) {
	raw, e := l.run("-j", "-4", "neigh", "show", "nud", "permanent")
	if e != nil {
		return nil, e
	}
	var rows []struct {
		Dev    string
		Dst    string
		LLAddr string
	}
	if e = json.Unmarshal(raw, &rows); e != nil {
		return nil, e
	}
	ans := map[string]string{}
	for _, r := range rows {
		ans[r.Dev+"/"+r.Dst] = r.LLAddr
	}
	return ans, nil
}
func (a Neighbor) key() string      { return a.Interface + "/" + a.IP }
func (a Neighbor) hardware() string { v, _ := net.ParseMAC(a.MAC); return v.String() }
func (l Linux) neighbors(old, next []Neighbor, verify bool) error {
	if len(old)+len(next) == 0 {
		return nil
	}
	entries, e := l.permanent()
	if e != nil {
		return e
	}
	want := map[string]bool{}
	for _, a := range next {
		want[a.key()] = true
	}
	var problems []error
	for _, a := range old {
		if !want[a.key()] && entries[a.key()] == a.hardware() {
			problems = append(problems, l.cmd("-4", "neigh", "del", a.IP, "dev", a.Interface))
		}
	}
	for _, a := range next {
		if entries[a.key()] == a.hardware() {
			continue
		}
		if verify {
			return fmt.Errorf("не подтверждена статическая запись ARP %s", a.IP)
		}
		problems = append(problems, l.cmd("-4", "neigh", "replace", a.IP, "lladdr", a.hardware(), "nud", "permanent", "dev", a.Interface))
	}
	return errors.Join(problems...)
}
func (b ExtendedBackend) Prepare(c, old Config) (Snapshot, Plan, error) {
	s, p, e := b.Backend.Prepare(c, old)
	if e != nil || (!c.Extended() && !old.Extended()) {
		return s, p, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b.Host.ctx = ctx
	x := &ExtraSnapshot{Before: old.Advanced.clone(), After: c.Advanced.clone()}
	x.KeepBase = onlyServicesChanged(c, old)
	s.Extra = x
	live, routes, e := b.Host.live()
	if e != nil {
		return s, p, e
	}
	if u := c.Uplink; u != nil {
		if _, owned := old.Map()[u.Interface]; !owned && len(live[u.Interface].Link.Addresses) != 0 {
			return s, p, errors.New("для первого подключения выберите свободный порт без действующих IP")
		}
		if slices.Contains(s.Protected, u.Interface) {
			return s, p, errors.New("WAN не может использовать защищённый LAN и его зависимости")
		}
		if u.Mode == "pppoe" {
			if _, exists := live[PPPName]; exists && (old.Uplink == nil || old.Uplink.Mode != "pppoe") {
				return s, p, errors.New("интерфейс gfwppp0 уже занят")
			}
		}
		for _, r := range routes {
			if r.Route.Destination == "0.0.0.0/0" && r.Route.Interface != u.Interface && r.Route.Interface != PPPName && r.Route.Metric == u.Metric {
				return s, p, errors.New("метрика WAN совпадает с внешним маршрутом")
			}
		}
		p.Actions = append(p.Actions, fmt.Sprintf("WAN %s · %s · метрика %d", u.Interface, u.Mode, u.Metric))
	}
	if v := c.VRRP; v != nil {
		links := map[string]Link{}
		for k, r := range live {
			links[k] = r.Link
		}
		if err := v.checkLinks(links); err != nil {
			return s, p, err
		}
		p.Warnings = append(p.Warnings, "VRRP требует IP-протокол 112 в обоих направлениях между узлами. Убедитесь, что адрес активен только на одном узле.")
	}
	for _, d := range b.jobs(c.Advanced) {
		if e = d.preflight(ctx); e != nil {
			return s, p, e
		}
		if d.id == "chrony" {
			p.Actions = append(p.Actions, "Системная "+d.unit()+" · применить источники и подсети GFW, сохранить файлы ОС")
			p.Warnings = append(p.Warnings, "При удалении профиля NTP вернутся источники и настройки chrony из ОС.")
		} else {
			if d.id == "frr" {
				p.Actions = append(p.Actions, fmt.Sprintf("FRRouting · Router ID %s · соседей BGP %d · интерфейсов протоколов %d", c.FRR.RouterID, len(c.FRR.Peers), len(c.FRR.Links)))
				p.Warnings = append(p.Warnings, "При перезапуске FRR соседства устанавливаются заново. Доступ для протоколов задаётся правилами МСЭ.")
			} else {
				p.Actions = append(p.Actions, "Запустить "+d.unit())
			}
		}
	}
	for _, d := range b.jobs(old.Advanced) {
		if !slices.ContainsFunc(b.jobs(c.Advanced), func(j daemon) bool { return j.id == d.id }) {
			if d.id == "chrony" {
				p.Actions = append(p.Actions, "Вернуть системную конфигурацию chrony")
			} else {
				p.Actions = append(p.Actions, "Остановить "+d.unit())
			}
		}
	}
	links := c.Map()
	for name, r := range live {
		if _, managed := links[name]; !managed && !slices.Contains(s.Scope, name) {
			links[name] = r.Link
		}
	}
	if e = c.Advanced.checkLinks(links); e != nil {
		return s, p, e
	}
	if len(c.RA) > 0 {
		v, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err != nil || strings.TrimSpace(string(v)) != "1" {
			return s, p, errors.New("IPv6 RA требует включённой маршрутизации IPv6")
		}
	}
	if len(c.ARP) > 0 {
		entries, err := b.Host.permanent()
		if err != nil {
			return s, p, err
		}
		for _, a := range c.ARP {
			if mac := entries[a.key()]; mac != "" && !slices.ContainsFunc(old.ARP, func(v Neighbor) bool { return v.key() == a.key() && v.hardware() == mac }) {
				return s, p, fmt.Errorf("уже есть внешняя статическая запись ARP %s", a.IP)
			}
		}
	}
	if len(c.ARP)+len(old.ARP) > 0 {
		p.Actions = append(p.Actions, fmt.Sprintf("Статический ARP · %d → %d", len(old.ARP), len(c.ARP)))
	}
	for _, card := range append(slices.Clone(c.Cards), old.Cards...) {
		n := card.Interface
		if _, ok := findCard(x.Cards, n); ok {
			continue
		}
		if slices.Contains(s.Protected, n) || live[n].Link.Type != "physical" {
			return s, p, fmt.Errorf("%s: нужна физическая карта вне защищённого LAN", n)
		}
		current, err := readCard(ctx, n)
		if err != nil {
			return s, p, err
		}
		x.Cards = append(x.Cards, current)
		if _, kept := findCard(c.Cards, n); kept {
			if original, ok := findCard(b.Defaults(), n); ok {
				current = original
			}
			x.Defaults = append(x.Defaults, current)
		}
		p.Actions = append(p.Actions, "Проверить и применить GRO/GSO/TSO на "+n)
	}
	return s, p, nil
}
func (a Advanced) checkLinks(links map[string]Link) error {
	if a.VRRP != nil {
		if err := a.VRRP.checkLinks(links); err != nil {
			return err
		}
	}
	if u := a.Uplink; u != nil {
		delete(links, u.Interface)
		if u.Mode == "pppoe" {
			delete(links, PPPName)
		}
	}
	if r := a.Relay; r != nil {
		for _, name := range []string{r.Interface, r.Upstream} {
			l := links[name]
			if !l.Up || !slices.ContainsFunc(l.Addresses, func(v string) bool { p, _ := netip.ParsePrefix(v); return p.Addr().Is4() }) {
				return fmt.Errorf("DHCP Relay: на %s нужен IPv4", name)
			}
		}
	}
	for _, r := range a.RA {
		l := links[r.Interface]
		prefix, _ := netip.ParsePrefix(r.Prefix)
		if !l.Up || !slices.ContainsFunc(l.Addresses, func(v string) bool { p, _ := netip.ParsePrefix(v); return p.Masked() == prefix }) {
			return fmt.Errorf("IPv6 RA: назначьте на %s адрес из %s с маской /64", r.Interface, r.Prefix)
		}
	}
	for _, n := range a.ARP {
		l := links[n.Interface]
		ip, _ := netip.ParseAddr(n.IP)
		onLink := false
		for _, v := range l.Addresses {
			p, _ := netip.ParsePrefix(v)
			if p.Addr() == ip {
				return fmt.Errorf("ARP: собственный адрес %s", n.IP)
			}
			if p.Contains(ip) {
				onLink = true
			}
		}
		if !l.Up || !onLink {
			return fmt.Errorf("ARP: %s не входит в подключённую подсеть %s", n.IP, n.Interface)
		}
	}
	return nil
}

// A service-only transaction must not tear down the WAN carrier or renew a
// lease. Equal revisions during boot recovery still need real reconciliation.
func onlyServicesChanged(c, old Config) bool {
	if reflect.DeepEqual(c.Advanced, old.Advanced) {
		return false
	}
	c.Advanced = Advanced{Uplink: c.Uplink}
	old.Advanced = Advanced{Uplink: old.Uplink}
	return reflect.DeepEqual(Canonical(c), Canonical(old))
}
func changedJobs(jobs, other []daemon, keep bool) []daemon {
	if !keep {
		return jobs
	}
	return slices.DeleteFunc(slices.Clone(jobs), func(job daemon) bool {
		return slices.ContainsFunc(other, func(d daemon) bool { return reflect.DeepEqual(job, d) })
	})
}
func (b ExtendedBackend) changeJobs(a, other Advanced, keep bool) []daemon {
	return changedJobs(b.jobs(a), b.jobs(other), keep)
}

// Do not bounce the OS service through its original profile on edits.
func (b ExtendedBackend) stopList(a, other Advanced, keep bool) []daemon {
	return slices.DeleteFunc(b.changeJobs(a, other, keep), func(d daemon) bool { return d.id == "chrony" && other.NTP != nil })
}
func (b ExtendedBackend) Activate(c, old Config) error {
	if !c.Extended() && !old.Extended() {
		return b.Backend.Activate(c, old)
	}
	if e := Validate(c); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	b.Host.ctx = ctx
	keep := onlyServicesChanged(c, old)
	if e := stopJobs(ctx, b.stopList(old.Advanced, c.Advanced, keep), nil); e != nil {
		return e
	}
	if keep {
		if e := b.Backend.Verify(c); e != nil {
			return e
		}
		if e := b.Host.neighbors(old.ARP, c.ARP, false); e != nil {
			return e
		}
	} else {
		if e := b.Host.neighbors(old.ARP, nil, false); e != nil {
			return e
		}
		if e := b.Backend.Activate(c, old); e != nil {
			return e
		}
	}
	for _, card := range b.Defaults() {
		if _, kept := findCard(c.Cards, card.Interface); !kept {
			if e := writeCard(ctx, card); e != nil {
				return e
			}
		}
	}
	if e := b.applyExtras(ctx, c.Advanced, b.changeJobs(c.Advanced, old.Advanced, keep)); e != nil {
		return e
	}
	return b.verifyExtras(ctx, c.Advanced)
}
func (b ExtendedBackend) applyExtras(ctx context.Context, a Advanced, jobs []daemon) error {
	var problems []error
	for _, card := range a.Cards {
		problems = append(problems, writeCard(ctx, card))
	}
	problems = append(problems, b.Host.neighbors(nil, a.ARP, false))
	for _, d := range jobs {
		problems = append(problems, d.start(ctx))
	}
	if len(jobs) > 0 {
		time.Sleep(350 * time.Millisecond)
	}
	return errors.Join(problems...)
}
func (b ExtendedBackend) Restore(s Snapshot) error {
	x := s.Extra
	if x == nil {
		return b.Backend.Restore(s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b.Host.ctx = ctx
	// Continue restoring the interface files and IPs even if a daemon is missing.
	var problems []error
	problems = append(problems, stopJobs(ctx, b.stopList(x.After, x.Before, x.KeepBase), slices.DeleteFunc(b.changeJobs(x.Before, x.After, x.KeepBase), func(d daemon) bool { return d.id == "chrony" })))
	if x.KeepBase {
		problems = append(problems, b.Host.neighbors(x.After.ARP, x.Before.ARP, false))
	} else {
		problems = append(problems, b.Host.neighbors(x.After.ARP, nil, false))
		problems = append(problems, b.Backend.Restore(s))
	}
	a := x.Before
	a.Cards = x.Cards
	jobs := b.changeJobs(x.Before, x.After, x.KeepBase)
	// Power loss drops even the unchanged transient units.
	if x.KeepBase {
		for _, d := range b.jobs(x.Before) {
			if !slices.ContainsFunc(jobs, func(v daemon) bool { return v.id == d.id }) && !unitActive(ctx, d.unit()) {
				jobs = append(jobs, d)
			}
		}
	}
	problems = append(problems, b.applyExtras(ctx, a, jobs))
	problems = append(problems, b.verifyExtras(ctx, a))
	return errors.Join(problems...)
}
func (b ExtendedBackend) Verify(c Config) error {
	if err := b.Backend.Verify(c); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	b.Host.ctx = ctx
	return b.verifyExtras(ctx, c.Advanced)
}
func (b ExtendedBackend) verifyExtras(ctx context.Context, a Advanced) error {
	for _, d := range b.jobs(a) {
		if d.id == "frr" && !d.frrReady(ctx) {
			return errors.New("FRR: нет связи с выбранными демонами")
		}
		if d.id == "chrony" {
			profile, err := currentClockFile()
			if err != nil || profile == nil || !strings.HasSuffix(profile.Body, strings.Join(d.args, "\n")+"\n") {
				return errors.New("профиль системной chrony отличается от сетевой ревизии")
			}
		}
		if !unitActive(ctx, d.unit()) {
			return fmt.Errorf("служба %s не запущена, проверьте журнал systemd", d.unit())
		}
	}
	for _, v := range a.Cards {
		current, e := readCard(ctx, v.Interface)
		if e != nil {
			return e
		}
		if current != v {
			return fmt.Errorf("%s: изменились параметры сетевой карты", v.Interface)
		}
	}
	return b.Host.neighbors(nil, a.ARP, true)
}

// Only gate confirmation on carrier/lease availability. On boot the agent
// must remain usable while the provider is offline.
func (b ExtendedBackend) CheckClock(n *Clock) error {
	if n != nil && clockUnit() != "" && !ReadClock(context.Background()).Matches(n) {
		return errors.New("NTP: дождитесь синхронизации с выбранными серверами перед подтверждением")
	}
	return nil
}
func (b ExtendedBackend) CheckUplink(c Config) error {
	if c.Uplink == nil {
		return nil
	}
	live, routes, e := b.Host.live()
	if e != nil {
		return e
	}
	return c.Uplink.ready(live, routes)
}
func (u Uplink) ready(live map[string]RuntimeLink, routes []RuntimeRoute) error {
	name := u.Interface
	if u.Mode == "pppoe" {
		name = PPPName
	}
	l := live[name].Link
	if l.Up && slices.ContainsFunc(l.Addresses, func(v string) bool { p, _ := netip.ParsePrefix(v); return p.Addr().Is4() && p.Addr().IsGlobalUnicast() }) {
		for _, r := range routes {
			if r.Route.Interface == name && r.Route.Destination == "0.0.0.0/0" && r.Route.Metric == u.Metric && (u.Mode == "pppoe" || r.Protocol == "dhcp" || r.Protocol == "16") {
				return nil
			}
		}
	}
	return fmt.Errorf("WAN %s: ожидается IPv4 и маршрут по умолчанию с метрикой %d", name, u.Metric)
}

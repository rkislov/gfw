//go:build linux

package netconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type tcQdisc struct {
	Kind   string `json:"kind"`
	Handle string `json:"handle"`
	Parent string `json:"parent"`
	Root   bool   `json:"root"`
}

func (l Linux) tc(args ...string) ([]byte, error) {
	path := l.TC
	if path == "" {
		var err error
		path, err = exec.LookPath("tc")
		if err != nil {
			return nil, fmt.Errorf("найти tc из пакета iproute2: %w", err)
		}
	}
	ctx := l.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return command(ctx, path, args...)
}
func qosHas(c *QoSConfig, iface string) bool {
	if c == nil {
		return false
	}
	for _, q := range c.Interfaces {
		if q.Name == iface {
			return true
		}
	}
	return false
}
func (l Linux) qosRoot(iface string) (tcQdisc, error) {
	raw, err := l.tc("-j", "qdisc", "show", "dev", iface)
	if err != nil {
		return tcQdisc{}, err
	}
	var entries []tcQdisc
	if err = json.Unmarshal(raw, &entries); err != nil {
		return tcQdisc{}, err
	}
	for _, q := range entries {
		if q.Root || q.Parent == "root" || q.Parent == "" {
			return q, nil
		}
	}
	return tcQdisc{}, fmt.Errorf("%s: корневой qdisc не найден", iface)
}
func knownDefaultQdisc(q tcQdisc) bool {
	return q.Handle == "0:" && (q.Kind == "noqueue" || q.Kind == "mq" || q.Kind == "pfifo_fast" || q.Kind == "fq_codel" || q.Kind == "fq")
}
func (l Linux) checkQoSRoot(iface string, owned bool) error {
	raw, err := l.tc("-j", "qdisc", "show", "dev", iface)
	if err != nil {
		return err
	}
	var entries []tcQdisc
	if err = json.Unmarshal(raw, &entries); err != nil {
		return err
	}
	var q tcQdisc
	for _, entry := range entries {
		if entry.Root || entry.Parent == "root" || entry.Parent == "" {
			q = entry
			break
		}
	}
	if q.Kind == "" {
		return fmt.Errorf("%s: корневой qdisc не найден", iface)
	}
	if q.Kind == "htb" && q.Handle == "1:" && owned {
		return nil
	}
	if knownDefaultQdisc(q) {
		for _, child := range entries {
			if child == q {
				continue
			}
			if !knownDefaultQdisc(child) {
				return fmt.Errorf("%s: обнаружена пользовательская дочерняя qdisc %s %s; ручная конфигурация защищена", iface, child.Kind, child.Handle)
			}
		}
		return nil
	}
	return fmt.Errorf("%s: корневой qdisc %s %s не принадлежит GFW; ручная конфигурация защищена", iface, q.Kind, q.Handle)
}
func (l Linux) prepareQoS(target, old Config) error {
	if target.QoS == nil && old.QoS == nil {
		return nil
	}
	configs := map[string]bool{}
	if target.QoS != nil {
		for _, q := range target.QoS.Interfaces {
			configs[q.Name] = true
		}
	}
	if old.QoS != nil {
		for _, q := range old.QoS.Interfaces {
			configs[q.Name] = true
		}
	}
	links := map[string]bool{}
	for _, v := range target.Interfaces {
		links[v.Name] = true
	}
	for _, v := range old.Interfaces {
		links[v.Name] = true
	}
	for iface := range configs {
		if _, err := net.InterfaceByName(iface); err != nil {
			if links[iface] {
				continue
			}
			return err
		}
		if err := l.checkQoSRoot(iface, qosHas(old.QoS, iface)); err != nil {
			return err
		}
	}
	return nil
}
func qosRate(v uint64) string              { return fmt.Sprintf("%dbit", v) }
func qosClassName(iface, id string) string { return fmt.Sprintf("1:%x", qosClassID(iface, id)) }
func filterFamilies(cl QoSClass) []string {
	for _, raw := range []string{cl.Source, cl.Destination} {
		if raw != "" {
			p, _ := netip.ParsePrefix(raw)
			if p.Addr().Is4() {
				return []string{"ip"}
			}
			return []string{"ipv6"}
		}
	}
	return []string{"ip", "ipv6"}
}
func appendFlower(args []string, cl QoSClass) []string {
	if cl.Source != "" {
		args = append(args, "src_ip", cl.Source)
	}
	if cl.Destination != "" {
		args = append(args, "dst_ip", cl.Destination)
	}
	if cl.Protocol != "any" {
		args = append(args, "ip_proto", cl.Protocol)
	}
	if cl.DestinationPort != 0 {
		args = append(args, "dst_port", fmt.Sprint(cl.DestinationPort))
	}
	return args
}
func (l Linux) configureQoS(q QoSInterface) error {
	// An internal HTB node cannot receive unmatched traffic. Give it a
	// dedicated leaf and let that leaf borrow idle bandwidth.
	remaining := q.Rate
	for _, c := range q.Classes {
		remaining -= c.MinRate
	}
	commands := [][]string{
		{"qdisc", "replace", "dev", q.Name, "root", "handle", "1:", "htb", "default", "2", "r2q", "10"},
		{"class", "replace", "dev", q.Name, "parent", "1:", "classid", "1:1", "htb", "rate", qosRate(q.Rate), "ceil", qosRate(q.Rate)},
		{"class", "replace", "dev", q.Name, "parent", "1:1", "classid", "1:2", "htb", "rate", qosRate(max(remaining, 8)), "ceil", qosRate(q.Rate), "prio", "7"},
		{"qdisc", "replace", "dev", q.Name, "parent", "1:2", "handle", "2:", "fq_codel"},
	}
	classes := append([]QoSClass{}, q.Classes...)
	sort.Slice(classes, func(i, j int) bool {
		if classes[i].Priority != classes[j].Priority {
			return classes[i].Priority < classes[j].Priority
		}
		return classes[i].ID < classes[j].ID
	})
	for _, cl := range classes {
		classid := qosClassName(q.Name, cl.ID)
		commands = append(commands, []string{"class", "replace", "dev", q.Name, "parent", "1:1", "classid", classid, "htb", "rate", qosRate(cl.MinRate), "ceil", qosRate(cl.MaxRate), "prio", fmt.Sprint(cl.Priority)})
		minor := qosClassID(q.Name, cl.ID)
		commands = append(commands, []string{"qdisc", "replace", "dev", q.Name, "parent", classid, "handle", fmt.Sprintf("%x:", minor), "fq_codel"})
	}
	filterPrio, l7Prio := 100, 1
	for _, cl := range classes {
		if cl.L7Tag != 0 {
			commands = append(commands, []string{"filter", "replace", "dev", q.Name, "protocol", "all", "parent", "1:", "prio", fmt.Sprint(l7Prio), "handle", fmt.Sprintf("0x4c37%04x", cl.L7Tag), "fw", "classid", qosClassName(q.Name, cl.ID)})
			l7Prio++
			continue
		}
		for _, family := range filterFamilies(cl) {
			args := []string{"filter", "replace", "dev", q.Name, "protocol", family, "parent", "1:", "prio", fmt.Sprint(filterPrio), "flower"}
			args = appendFlower(args, cl)
			args = append(args, "classid", qosClassName(q.Name, cl.ID))
			commands = append(commands, args)
			filterPrio++
		}
	}
	for _, args := range commands {
		if _, err := l.tc(args...); err != nil {
			return fmt.Errorf("QoS %s: %w", q.Name, err)
		}
	}
	return nil
}
func (l Linux) applyQoS(target, previous *QoSConfig) error {
	if target == nil && previous == nil {
		return nil
	}
	old := map[string]QoSInterface{}
	if previous != nil {
		for _, q := range previous.Interfaces {
			old[q.Name] = q
		}
	}
	next := map[string]QoSInterface{}
	if target != nil {
		for _, q := range target.Interfaces {
			next[q.Name] = q
		}
	}
	names := []string{}
	for n := range old {
		names = append(names, n)
	}
	for n := range next {
		if _, ok := old[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		_, targetExists := next[name]
		if _, err := net.InterfaceByName(name); err != nil {
			if targetExists {
				return fmt.Errorf("QoS-интерфейс %s отсутствует после применения сети", name)
			}
			continue
		}
		if err := l.checkQoSRoot(name, oldHasQoS(old, name)); err != nil {
			return err
		}
	}
	for _, name := range names {
		q, exists := next[name]
		if exists {
			// Replacing an HTB root in place can leave filters for deleted classes.
			if oldHasQoS(old, name) {
				root, err := l.qosRoot(name)
				if err != nil {
					return err
				}
				if root.Kind == "htb" && root.Handle == "1:" {
					if _, err = l.tc("qdisc", "del", "dev", name, "root"); err != nil {
						return err
					}
				}
			}
			if err := l.configureQoS(q); err != nil {
				return err
			}
			continue
		}
		root, err := l.qosRoot(name)
		if err != nil {
			continue
		}
		if root.Kind == "htb" && root.Handle == "1:" {
			if _, err = l.tc("qdisc", "del", "dev", name, "root"); err != nil && !strings.Contains(err.Error(), "No such file or directory") {
				return err
			}
		}
	}
	return nil
}
func oldHasQoS(old map[string]QoSInterface, name string) bool { _, ok := old[name]; return ok }
func (l Linux) verifyQoS(c Config) error {
	if c.QoS == nil {
		return nil
	}
	for _, q := range c.QoS.Interfaces {
		root, err := l.qosRoot(q.Name)
		if err != nil {
			return err
		}
		if root.Kind != "htb" || root.Handle != "1:" {
			return fmt.Errorf("QoS %s не установлен", q.Name)
		}
	}
	return nil
}

// Read only classes belonging to the confirmed configuration.
func QueueStats(ctx context.Context, cfg *QoSConfig) ([]QueueSample, error) {
	samples := []QueueSample{}
	if cfg == nil {
		return samples, nil
	}
	host := Linux{ctx: ctx}
	for _, q := range cfg.Interfaces {
		raw, err := host.tc("-s", "-j", "class", "show", "dev", q.Name)
		if err != nil {
			return nil, err
		}
		var entries []struct {
			Handle string                                           `json:"handle"`
			Class  string                                           `json:"class"`
			Stats  *struct{ Bytes, Packets, Drops, Backlog uint64 } `json:"stats"`
		}
		if err = json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		names := map[string]string{"1:1": "Весь канал", "1:2": "Остальной трафик"}
		limits := map[string]uint64{"1:1": q.Rate, "1:2": q.Rate}
		for _, c := range q.Classes {
			key := qosClassName(q.Name, c.ID)
			names[key] = c.Name
			limits[key] = c.MaxRate
		}
		for _, e := range entries {
			name, ok := names[e.Handle]
			if !ok || e.Class != "htb" || e.Stats == nil {
				continue
			}
			v := e.Stats
			samples = append(samples, QueueSample{q.Name, e.Handle, name, limits[e.Handle], v.Bytes, v.Packets, v.Drops, v.Backlog})
			delete(names, e.Handle)
		}
		if len(names) != 0 {
			return nil, fmt.Errorf("неполная статистика HTB на %s", q.Name)
		}
	}
	return samples, nil
}

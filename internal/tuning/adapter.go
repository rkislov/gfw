package tuning

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

type Request struct {
	CPUs     string         `json:"cpus,omitempty"`
	Name     string         `json:"name"`
	Profile  string         `json:"profile"`
	Custom   map[string]int `json:"custom,omitempty"`
	Steering bool           `json:"steering"`
	Token    string         `json:"token,omitempty"`
}
type Change struct {
	Key      string `json:"key"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Writable bool   `json:"writable"`
}
type Adapter struct {
	Name     string            `json:"name"`
	Driver   string            `json:"driver"`
	MAC      string            `json:"mac"`
	Index    int               `json:"index"`
	Family   string            `json:"family"`
	NUMA     string            `json:"numa"`
	CPU      string            `json:"cpu"`
	RX       int               `json:"rx"`
	TX       int               `json:"tx"`
	Profile  string            `json:"profile"`
	Changes  []Change          `json:"changes"`
	Notes    []string          `json:"notes"`
	Token    string            `json:"token"`
	Active   *Trial            `json:"active,omitempty"`
	Counters map[string]uint64 `json:"counters"`
}
type Trial struct {
	Name     string            `json:"name"`
	Profile  string            `json:"profile"`
	MAC      string            `json:"mac"`
	Index    int               `json:"index"`
	Boot     string            `json:"boot"`
	Token    string            `json:"token"`
	Deadline int64             `json:"deadline"`
	Changes  []Change          `json:"changes"`
	Before   map[string]uint64 `json:"before"`
}
type Guard struct{ LAN, IDS, XDP, Managed []string }
type Controller struct {
	path   string
	trials map[string]*Trial
	read   func(string, string) (string, error)
	write  func(string, string, string) error
}

func NewController(dir string) *Controller {
	return &Controller{path: filepath.Join(dir, "adapters.json"), trials: map[string]*Trial{}, read: readKnob, write: writeKnob}
}
func family(d string) string {
	switch d {
	case "e1000", "e1000e", "igb", "igc", "ixgbe", "i40e", "ice", "iavf", "ixgbevf":
		return "Intel"
	case "mlx4_en", "mlx5_core":
		return "NVIDIA Mellanox"
	case "tg3", "bnx2", "bnx2x", "bnxt_en":
		return "Broadcom"
	case "r8169", "r8168", "r8125":
		return "Realtek"
	case "atlantic", "sky2":
		return "Marvell"
	case "veth", "virtio_net", "vmxnet3", "hv_netvsc", "ena", "gve", "xen_netfront":
		return "VM"
	default:
		return "Linux"
	}
}
func (a *Adapter) selectProfile(r Request, g Guard) {
	a.Family = family(a.Driver)
	a.Profile = r.Profile
	if a.Profile == "auto" {
		switch {
		case slices.Contains(g.IDS, a.Name):
			a.Profile = "ids"
		case slices.Contains(g.XDP, a.Name):
			a.Profile = "xdp"
		case a.Family == "VM":
			a.Profile = "vm"
		default:
			a.Profile = "firewall"
		}
	}
}
func (a *Adapter) add(k string, v, target int, writable bool, r Request) {
	if r.Profile == "custom" {
		target = v
		if n, ok := r.Custom[k]; ok {
			target = n
		}
	}
	a.Changes = append(a.Changes, Change{k, strconv.Itoa(v), strconv.Itoa(target), writable})
}
func (a *Adapter) seal() {
	x := *a
	x.Counters = nil
	x.Active = nil
	x.Token = ""
	b, _ := json.Marshal(x)
	a.Token = fmt.Sprintf("%x", sha256.Sum256(b))
}
func (c *Controller) save() error {
	b, err := json.Marshal(c.trials)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.path), ".nic-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), c.path)
}
func (c *Controller) Recover() error {
	b, e := os.ReadFile(c.path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if e = json.Unmarshal(b, &c.trials); e != nil || c.trials == nil {
		return errors.New("повреждён журнал адаптеров")
	}
	for n, t := range c.trials {
		if t == nil || n != t.Name {
			return errors.New("повреждён профиль адаптера")
		}
		if t.Boot != bootID() {
			delete(c.trials, n)
		}
	}
	return c.Expire(time.Now(), true)
}
func (c *Controller) Conflicts(name string, g Guard) bool {
	if t := c.trials[name]; t != nil && slices.Contains(g.Managed, name) {
		for _, v := range t.Changes {
			if v.Key == "gro" {
				return true
			}
		}
	}
	if t := c.trials[name]; t != nil && (slices.Contains(g.IDS, name) || slices.Contains(g.XDP, name)) {
		for _, v := range t.Changes {
			if v.Key == "rx" || v.Key == "tx" || v.Key == "rss" || v.Key == "gro" {
				return true
			}
		}
	}
	return false
}
func (c *Controller) Pending() bool {
	if c == nil {
		return false
	}
	for _, t := range c.trials {
		if t.Deadline != 0 {
			return true
		}
	}
	return false
}
func (c *Controller) Expire(now time.Time, restart bool) error {
	if c == nil {
		return nil
	}
	for _, t := range c.trials {
		if t.Deadline != 0 && (restart || now.Unix() >= t.Deadline) {
			return c.restore(t)
		}
	}
	return nil
}
func (c *Controller) restore(t *Trial) error {
	if !sameLink(t) {
		return errors.New("изменился адаптер, откат остановлен")
	}
	var err error
	for _, v := range slices.Backward(t.Changes) {
		current, e := c.read(t.Name, v.Key)
		if e == nil && current != v.Before {
			if current != v.After {
				e = errors.New("значение изменено извне")
			} else {
				e = c.set(t.Name, v.Key, v.Before)
			}
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", v.Key, e))
		}
	}
	if err != nil {
		return err
	}
	delete(c.trials, t.Name)
	if err = c.save(); err != nil {
		c.trials[t.Name] = t
	}
	return err
}
func (c *Controller) set(name, k, v string) error {
	if e := c.write(name, k, v); e != nil {
		return e
	}
	cur, e := c.read(name, k)
	if e != nil {
		return e
	}
	if cur != v {
		return fmt.Errorf("%s: драйвер вернул %s вместо %s", k, cur, v)
	}
	return nil
}
func (c *Controller) apply(a Adapter, now time.Time) error {
	t := &Trial{Name: a.Name, Profile: a.Profile, MAC: a.MAC, Index: a.Index, Boot: bootID(), Token: a.Token, Before: a.Counters, Deadline: now.Add(90 * time.Second).Unix()}
	for _, v := range a.Changes {
		if v.Writable && v.Before != v.After {
			t.Changes = append(t.Changes, v)
		}
	}
	if len(t.Changes) == 0 || t.Boot == "" || !sameLink(t) {
		return errors.New("нет доступных изменений или адаптер изменился")
	}
	c.trials[a.Name] = t
	if err := c.save(); err != nil {
		delete(c.trials, a.Name)
		return err
	}
	for _, v := range t.Changes {
		if e := c.set(a.Name, v.Key, v.After); e != nil {
			// A driver may round a requested value. Restore the exact previous
			// setting immediately while the operation still owns the adapter.
			if cur, err := c.read(a.Name, v.Key); err == nil && cur != v.Before && cur != v.After {
				e = errors.Join(e, c.set(a.Name, v.Key, v.Before))
			}
			return errors.Join(e, c.restore(t))
		}
	}
	return nil
}
func (c *Controller) Run(action string, r Request, g Guard, now time.Time) ([]Adapter, error) {
	if err := c.Expire(now, false); err != nil && action != "plan" {
		return nil, err
	}
	if r.Profile == "" {
		r.Profile = "auto"
	}
	if !slices.Contains([]string{"auto", "1g", "10g", "25g", "firewall", "throughput", "latency", "ids", "xdp", "vpn", "vm", "custom"}, r.Profile) {
		return nil, errors.New("неизвестный профиль")
	}
	if action != "plan" {
		if r.Token == "" || r.Name == "" {
			return nil, errors.New("требуется предпросмотр")
		}
		t := c.trials[r.Name]
		switch action {
		case "apply":
			if t != nil || c.Pending() {
				return nil, errors.New("сначала завершите предыдущую операцию")
			}
			aa, e := inventory(r, g)
			if e != nil {
				return nil, e
			}
			if len(aa) != 1 || aa[0].Token != r.Token {
				return nil, errors.New("адаптер изменился, обновите расчёт")
			}
			if slices.Contains(g.LAN, r.Name) {
				return nil, errors.New("защищённый LAN")
			}
			if e = c.apply(aa[0], now); e != nil {
				return nil, e
			}
		case "confirm", "restore":
			if t == nil || t.Token != r.Token {
				return nil, errors.New("профиль устарел")
			}
			if action == "restore" {
				if e := c.restore(t); e != nil {
					return nil, e
				}
			} else {
				if t.Deadline == 0 || !sameLink(t) || slices.Contains(g.LAN, r.Name) || c.Conflicts(r.Name, g) {
					return nil, errors.New("нет активной пробы")
				}
				for _, v := range t.Changes {
					if cur, e := c.read(t.Name, v.Key); e != nil || cur != v.After {
						return nil, errors.New("настройки изменились")
					}
				}
				prev := t.Deadline
				t.Deadline = 0
				if e := c.save(); e != nil {
					t.Deadline = prev
					return nil, e
				}
			}
		default:
			return nil, errors.New("неизвестная операция")
		}
	}
	aa, e := inventory(r, g)
	for i := range aa {
		if t := c.trials[aa[i].Name]; t != nil {
			x := *t
			aa[i].Active = &x
		}
	}
	return aa, e
}

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"time"

	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/policy"
)

type WANStatus struct {
	JitterMS  float64   `json:"jitter_ms"`
	MeanMS    float64   `json:"mean_ms"`
	Excluded  []string  `json:"sla_excluded,omitempty"`
	Name      string    `json:"name"`
	LatencyMS float64   `json:"latency_ms"`
	Loss      float64   `json:"loss_percent"`
	Samples   int       `json:"samples"`
	Groups    []string  `json:"groups,omitempty"`
	Interface string    `json:"interface"`
	Gateway   string    `json:"gateway"`
	State     string    `json:"state"`
	Active    bool      `json:"active"`
	Failures  int       `json:"failures"`
	Successes int       `json:"successes"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

type networkPending struct {
	Previous netconfig.Snapshot `json:"previous"`
	Target   netconfig.Config   `json:"target"`
}

func (n *networkPending) unchangedLinks() bool {
	if n == nil || n.Previous.Extra == nil || !n.Previous.Extra.KeepBase {
		return false
	}
	a, b := n.Previous.Extra.Before, n.Target.Advanced
	a.NTP, b.NTP = nil, nil
	a.FRR, b.FRR = nil, nil
	return reflect.DeepEqual(a, b)
}

func (n *networkPending) clockOnly() bool {
	if n == nil || n.Previous.Extra == nil || !n.Previous.Extra.KeepBase {
		return false
	}
	a, b := n.Previous.Extra.Before, n.Target.Advanced
	a.NTP, b.NTP = nil, nil
	return reflect.DeepEqual(a, b)
}

type NetworkRequest struct {
	ID             string           `json:"id"`
	Revision       int64            `json:"revision"`
	TimeoutSeconds int              `json:"timeout_seconds"`
	Config         netconfig.Config `json:"config"`
}

type NetworkState struct {
	SDWANProfiles     []sdwanProfile   `json:"sd_wan_profiles,omitempty"`
	SDWANInstalled    bool             `json:"sd_wan_installed"`
	WANError          string           `json:"wan_error,omitempty"`
	Backend           string           `json:"backend,omitempty"`
	Enabled           bool             `json:"enabled"`
	ConfirmedRevision int64            `json:"confirmed_revision"`
	Confirmed         netconfig.Config `json:"confirmed"`
	Pending           *Record          `json:"pending,omitempty"`
	History           []Record         `json:"history"`
	WANs              []WANStatus      `json:"multi_wan,omitempty"`
	LAN               string           `json:"lan_interface"`
}

// SetNetworkBackend is called during startup, before Recover or HTTP serving.
func (m *Manager) SetNetworkBackend(b netconfig.Backend) {
	m.network = b
	var host netconfig.Linux
	switch v := b.(type) {
	case netconfig.Linux:
		host = v
	case netconfig.Netplan:
		host = v.Linux
	default:
		return
	}
	m.network = netconfig.ExtendedBackend{Backend: b, Host: host, Defaults: func() []netconfig.Card { return m.j.CardDefaults }}
}

// Diagnostics must describe the trial revision until it is confirmed or rolled back.
func (m *Manager) runningRouting() netconfig.Advanced {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.j.Pending; p != nil && p.Network != nil && p.Record.Status == "pending" {
		return p.Network.Target.Advanced
	}
	return m.networkConfig().Advanced
}

func (m *Manager) networkConfig() netconfig.Config {
	if m.j.NetworkConfirmed != nil {
		return *m.j.NetworkConfirmed
	}
	return netconfig.Empty()
}
func (m *Manager) networkMode() string {
	if backend, ok := m.network.(interface{ BackendName() string }); ok {
		return backend.BackendName()
	}
	if m.network != nil {
		return "etcnet"
	}
	return ""
}

func (m *Manager) NetworkState() NetworkState {
	m.mu.Lock()
	defer m.mu.Unlock()
	profiles := sdwanProfiles(sdwanProfilesPath)
	s := NetworkState{SDWANInstalled: len(profiles) > 0, SDWANProfiles: profiles, WANError: m.wanError, Backend: m.networkMode(), Enabled: m.network != nil, ConfirmedRevision: m.j.NetworkRevision, Confirmed: m.networkConfig(), History: append([]Record{}, m.j.History...), LAN: m.safety.LANInterface, WANs: append([]WANStatus{}, m.wanStatus...)}
	if m.j.Pending != nil {
		r := m.j.Pending.Record
		s.Pending = &r
	}
	return s
}
func (m *Manager) NetworkPlan(c netconfig.Config) (netconfig.Plan, error) {
	c = netconfig.Canonical(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.network == nil {
		return netconfig.Plan{}, errors.New("управление сетью в агенте отключено")
	}
	if err := m.checkZoneDependencies(c); err != nil {
		return netconfig.Plan{}, err
	}
	_, plan, err := m.network.Prepare(c, m.networkConfig())
	if m.j.ServicesConfirmed != nil {
		plan.Warnings = append(plan.Warnings, "После изменения интерфейсов слушатели DNS/DHCP будут привязаны заново; возможна краткая пауза.")
	}
	if c.MultiWAN != nil && c.MultiWAN.Enabled {
		plan.Warnings = append(plan.Warnings, "Multi-WAN проверяет каналы TCP-подключением к числовым IP и переключает маршруты в отдельных таблицах. Балансировка работает через ECMP; существующие соединения могут оборваться при отказе канала.")
	}
	if c.QoS != nil && len(c.QoS.Interfaces) > 0 {
		plan.Warnings = append(plan.Warnings, "QoS заменяет корневой qdisc выбранных интерфейсов на управляемый HTB/fq_codel. При откате исходный стандартный qdisc будет восстановлен; пользовательские qdisc заранее защищены проверкой.")
	}
	plan.CanApply = err == nil && m.j.Pending == nil
	return plan, err
}
func (m *Manager) NetworkApply(req NetworkRequest) (Record, error) {
	req.Config = netconfig.Canonical(req.Config)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.adapters.Pending() {
		return Record{}, ErrConflict
	}
	if m.stopping {
		return Record{}, fmt.Errorf("%w: agent shutting down", ErrConflict)
	}
	if m.network == nil {
		return Record{}, errors.New("управление сетью в агенте отключено")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`).MatchString(req.ID) || req.Revision < 1 || req.TimeoutSeconds < 30 || req.TimeoutSeconds > 600 {
		return Record{}, errors.New("нужны ID, ревизия и срок 30–600 секунд")
	}
	raw, _ := json.Marshal(req)
	sum := sha256.Sum256(append([]byte("network:"), raw...))
	digest := hex.EncodeToString(sum[:])
	if p := m.j.Pending; p != nil && p.Record.ID == req.ID {
		if p.Record.Digest != digest {
			return Record{}, fmt.Errorf("%w: ID использован с другими параметрами", ErrConflict)
		}
		return p.Record, nil
	}
	for _, r := range m.j.History {
		if r.ID == req.ID {
			if r.Digest != digest {
				return Record{}, fmt.Errorf("%w: ID использован с другими параметрами", ErrConflict)
			}
			return r, nil
		}
	}
	if m.j.Pending != nil {
		return Record{}, fmt.Errorf("%w: сначала завершите текущее изменение сети или firewall", ErrConflict)
	}
	previous, _, err := m.network.Prepare(req.Config, m.networkConfig())
	if err := m.checkZoneDependencies(req.Config); err != nil {
		return Record{}, err
	}
	if err != nil {
		return Record{}, err
	}
	now := m.now()
	r := Record{Kind: "network", ID: req.ID, Revision: req.Revision, CreatedAt: now.UTC(), Deadline: now.Add(time.Duration(req.TimeoutSeconds) * time.Second).UTC(), Digest: digest, Status: "applying"}
	m.expiresAt = now.Add(time.Duration(req.TimeoutSeconds) * time.Second)
	p := &pending{Record: r, Network: &networkPending{Previous: previous, Target: req.Config}}
	// Older agents must refuse the journal instead of silently discarding the
	// network recovery fields on a downgrade.
	m.j.Version = max(m.j.Version, 2)
	if req.Config.MultiWAN != nil && req.Config.MultiWAN.Enabled {
		// Older agents do not know how to remove the tagged routing tables.
		m.j.Version = max(m.j.Version, 17)
	}
	if previous.Extra != nil || req.Config.Extended() {
		m.j.Version = max(m.j.Version, 18)
	}
	if req.Config.NTP != nil || m.networkConfig().NTP != nil {
		m.j.Version = max(m.j.Version, 19)
	}
	if previous.Netplan != nil {
		m.j.Version = max(m.j.Version, 14)
	}
	m.j.Pending = p
	if err = m.save(m.j); err != nil {
		m.j.Pending = nil
		return Record{}, err
	}
	// Snapshot and intent have reached stable storage before either etcnet or
	// kernel state changes. Rollback remains independent of the web connection.
	if affectsFlow(p) {
		if err = m.pauseFlow(); err != nil {
			_, rb := m.rollback("suspending flowtable failed: " + err.Error())
			return Record{}, errors.Join(err, rb)
		}
	}
	if !p.Network.unchangedLinks() && m.xdp != nil && len(m.xdpConfig().Interfaces) > 0 {
		if err = m.xdp.Deactivate(); err != nil {
			_, rb := m.rollback("suspending XDP failed: " + err.Error())
			return Record{}, errors.Join(err, rb)
		}
		m.xdpError = "Ранняя фильтрация приостановлена до подтверждения сетевых изменений"
	}
	if err = m.network.Activate(req.Config, m.networkConfig()); err != nil {
		_, rb := m.rollback("network apply failed: " + err.Error())
		return Record{}, errors.Join(err, rb)
	}
	if !p.Network.unchangedLinks() {
		if err = m.activateWAN(req.Config, m.networkConfig()); err != nil {
			_, rb := m.rollback("Multi-WAN: " + err.Error())
			return Record{}, errors.Join(err, rb)
		}
		if err = m.restartNetworkConsumers(); err != nil {
			_, rb := m.rollback("service rebind after network change failed: " + err.Error())
			return Record{}, errors.Join(err, rb)
		}
	}
	p.Record.Status = "pending"
	if err = m.save(m.j); err != nil {
		_, rb := m.rollback("network state persistence failed")
		return Record{}, errors.Join(err, rb)
	}
	if m.expired() {
		_, err = m.rollback("network deadline expired during apply")
		return Record{}, errors.Join(ErrConflict, err)
	}
	return p.Record, nil
}

// Only enforce dependencies for interfaces managed in the changed module.
// An FRR interface can also be supplied by the operating system.
func keepRoutingLinks[T any](c netconfig.Config, before, after map[string]T) error {
	if c.FRR == nil || !c.FRR.Enabled {
		return nil
	}
	check := func(name string) error {
		if _, used := before[name]; used {
			if _, kept := after[name]; !kept {
				return fmt.Errorf("интерфейс %s используется FRR", name)
			}
		}
		return nil
	}
	for _, l := range c.FRR.Links {
		if err := check(l.Interface); err != nil {
			return err
		}
	}
	for _, s := range c.FRR.BFD {
		if err := check(s.Interface); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) checkZoneDependencies(c netconfig.Config) error {
	if c.MultiWAN.UsesSDWAN() && len(sdwanProfiles(sdwanProfilesPath)) == 0 {
		return errors.New("установите системный плагин SD-WAN или отключите SD-WAN в группах шлюзов")
	}
	if err := keepRoutingLinks(c, m.networkConfig().Map(), c.Map()); err != nil {
		return err
	}
	if c.Relay != nil && m.servicesConfig().DHCP.Enabled {
		return errors.New("сначала отключите локальный DHCP-сервер для использования DHCP Relay")
	}
	if c.Uplink != nil && c.Uplink.Interface == m.safety.LANInterface {
		return errors.New("защищённый LAN нельзя назначить внешним каналом")
	}
	if err := validateNetworkZones(c, m.j.FirewallConfig); err != nil {
		return err
	}
	if mw := c.MultiWAN; mw != nil && mw.Enabled {
		for _, w := range mw.WANs {
			if w.Interface == m.safety.LANInterface {
				return errors.New("Multi-WAN: защищённый LAN нельзя назначить внешним шлюзом")
			}
		}
		if err := preflightWAN(); err != nil {
			return err
		}
	}
	if err := m.checkIDSNetwork(c); err != nil {
		return err
	}
	if err := m.checkIPsecNetwork(c); err != nil {
		return err
	}

	for _, i := range m.openVPNConfig().Instances {
		for _, n := range c.Interfaces {
			if n.Name == i.Interface {
				return errors.New("TUN изменяется только через OpenVPN")
			}
		}
		if i.Enabled && i.Mode == "server" {
			for _, before := range m.networkConfig().Interfaces {
				for _, s := range before.Addresses {
					a, _ := netip.ParsePrefix(s)
					if a.Addr().String() == i.BindAddress {
						kept := false
						for _, after := range c.Interfaces {
							if after.Name == before.Name && after.Up {
								for _, s := range after.Addresses {
									a, _ := netip.ParsePrefix(s)
									if a.Addr().String() == i.BindAddress {
										kept = true
									}
								}
							}
						}
						if !kept {
							return errors.New("адрес интерфейса используется OpenVPN bind")
						}
					}
				}
			}
		}
	}

	for _, t := range m.wireGuardConfig().Tunnels {
		for _, l := range c.Interfaces {
			if l.Name == t.Name {
				return errors.New("WireGuard-интерфейс изменяется только через модуль VPN")
			}
		}
	}
	if err := m.checkServiceDependencies(c); err != nil {
		return err
	}
	if m.j.FirewallConfig == nil {
		return nil
	}
	old := m.networkConfig().Map()
	next := c.Map()
	for _, z := range m.j.FirewallConfig.Zones {
		for _, name := range z.Interfaces {
			if _, managed := old[name]; managed {
				if _, kept := next[name]; !kept {
					return fmt.Errorf("интерфейс %s используется подтверждённой зоной %s; сначала измените политику firewall", name, z.Name)
				}
			}
		}
	}
	return nil
}

func validateNetworkZones(c netconfig.Config, zones *policy.Config) error {
	m := c.MultiWAN
	if m == nil || !m.Enabled {
		if zones != nil {
			for _, r := range zones.Rules {
				if r.Gateway != "" {
					return errors.New("правила МСЭ используют Multi-WAN")
				}
			}
		}
	} else {
		targets := map[string]bool{}
		sdTargets := map[string]bool{}
		marks := map[uint32]string{}
		add := func(key string, f int) error {
			tag := policy.GatewayMark(key)
			if old, ok := marks[tag]; ok && old != key {
				return errors.New("конфликт меток Multi-WAN, измените имя группы")
			}
			marks[tag] = key
			targets[fmt.Sprintf("ipv%d/%s", f, key)] = true
			return nil
		}
		for _, w := range m.WANs {
			if err := add("wan:"+w.Interface, w.Family()); err != nil {
				return err
			}
		}
		for _, g := range m.Groups {
			sdTargets["group:"+g.Name] = g.SDWAN != nil
			if err := add("group:"+g.Name, g.Family); err != nil {
				return err
			}
		}
		if zones != nil {
			for _, r := range zones.Rules {
				if r.L7.UsesSDWAN() && !sdTargets[r.Gateway] {
					return fmt.Errorf("правило %s: выберите группу с активной стратегией SD-WAN", r.Name)
				}
				if r.Gateway != "" && !targets[r.Family+"/"+r.Gateway] {
					return fmt.Errorf("правило %s: выберите действующий шлюз или группу %s", r.Name, r.Family)
				}
			}
		}
	}

	if zones != nil {
		for _, zone := range zones.Zones {
			for _, name := range zone.Interfaces {
				if zone.Kind == "wan" {
					if c.Relay != nil && c.Relay.Interface == name {
						return errors.New("DHCP Relay нельзя слушать на WAN")
					}
					for _, r := range c.RA {
						if r.Interface == name {
							return errors.New("рассылка IPv6 RA на WAN запрещена")
						}
					}
				}
				if c.Uplink != nil && c.Uplink.Interface == name && zone.Kind != "wan" {
					return fmt.Errorf("интерфейс %s уже в зоне %s, для DHCP/PPPoE нужна зона WAN", name, zone.Name)
				}
			}
		}
	}
	return nil
}

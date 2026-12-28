package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/rkislov/gfw/internal/journalformat"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/policy"
)

// During IDS rollback the journal includes confirmed, previous and target snapshots.
const journalLimit = journalformat.MaxBytes

type diskJournal struct {
	path string
	lock *os.File
}

func openJournal(dir string) (*diskJournal, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	owner, owned := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !owned || int(owner.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("agent state directory must be private (0700), not a symlink")
	}
	f, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another agent owns the state directory")
	}
	return &diskJournal{path: filepath.Join(dir, "journal.json"), lock: f}, nil
}
func (d *diskJournal) close() error { return d.lock.Close() }
func (d *diskJournal) load() (journal, error) {
	f, err := os.Open(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return journal{Version: 1, History: []Record{}}, nil
	}
	if err != nil {
		return journal{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if len(raw) > journalLimit {
		return journal{}, errors.New("journal exceeds 96 MiB")
	}
	if err != nil {
		return journal{}, err
	}
	var j journal
	if err = json.Unmarshal(raw, &j); err != nil {
		return j, err
	}
	if !journalformat.Supported(j.Version) {
		return j, fmt.Errorf("unsupported journal version %d", j.Version)
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "network") != (j.Pending.Network != nil)) {
		return j, errors.New("inconsistent network recovery journal")
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "services") != (j.Pending.Services != nil)) {
		return j, errors.New("inconsistent services recovery journal")
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "wireguard") != (j.Pending.WireGuard != nil)) {
		return j, errors.New("inconsistent WireGuard recovery journal")
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "openvpn") != (j.Pending.OpenVPN != nil)) {
		return j, errors.New("inconsistent OpenVPN recovery journal")
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "ipsec") != (j.Pending.IPsec != nil)) {
		return j, errors.New("inconsistent IPsec recovery journal")
	}

	if j.Pending != nil && ((j.Pending.Record.Kind == "ids") != (j.Pending.IDS != nil)) {
		return j, errors.New("inconsistent IDS recovery journal")
	}
	if j.Pending != nil && ((j.Pending.Record.Kind == "xdp") != (j.Pending.XDP != nil)) {
		return j, errors.New("inconsistent XDP recovery journal")
	}
	return j, nil
}

// Do not let an older agent reinterpret a group-scoped allow as unconditional.
func requiresPolicyV28(c *policy.Config) bool {
	if c == nil {
		return false
	}
	for _, r := range c.Rules {
		if r.AccessGroup != "" {
			return true
		}
		if r.L7 != nil {
			for _, g := range r.L7.Groups {
				if g.QoS != 0 {
					return true
				}
			}
		}
	}
	return false
}
func requiresNetworkV28(c *netconfig.Config) bool {
	if c == nil {
		return false
	}
	if c.VRRP != nil && (c.VRRP.Conntrack || c.VRRP.Witness) {
		return true
	}
	if c.MultiWAN != nil {
		for _, w := range c.MultiWAN.WANs {
			if w.Gateway == "auto" {
				return true
			}
		}
	}
	if c.QoS != nil {
		for _, q := range c.QoS.Interfaces {
			for _, cl := range q.Classes {
				if cl.L7Tag != 0 {
					return true
				}
			}
		}
	}
	return false
}
func (d *diskJournal) save(j journal) error {
	if j.FirewallConfig != nil && j.FirewallConfig.PacketAudit || j.Pending != nil && j.Pending.FirewallConfig != nil && j.Pending.FirewallConfig.PacketAudit {
		j.Version = max(j.Version, 29)
	}
	if requiresPolicyV28(j.FirewallConfig) || requiresNetworkV28(j.NetworkConfirmed) || j.IDSConfirmed != nil && j.IDSConfirmed.CaptureThreads < 0 ||
		j.Pending != nil && (requiresPolicyV28(j.Pending.FirewallConfig) || j.Pending.Network != nil && requiresNetworkV28(&j.Pending.Network.Target) || j.Pending.IDS != nil && j.Pending.IDS.Target.CaptureThreads < 0) {
		j.Version = max(j.Version, 28)
	}
	if j.ServicesConfirmed != nil && len(j.ServicesConfirmed.DNS.ForwardZones) > 0 || j.Pending != nil && j.Pending.Services != nil && len(j.Pending.Services.Target.DNS.ForwardZones) > 0 {
		j.Version = max(j.Version, 27)
	}
	if j.FirewallConfig.HasRoutingRules() || j.Pending != nil && j.Pending.FirewallConfig.HasRoutingRules() {
		j.Version = max(j.Version, 27)
	}
	if j.NetworkConfirmed != nil && j.NetworkConfirmed.FRR != nil || j.Pending != nil && j.Pending.Network != nil && j.Pending.Network.Target.FRR != nil {
		j.Version = max(j.Version, 27)
	}
	if j.OpenVPNConfirmed.HasSites() || j.Pending != nil && j.Pending.OpenVPN != nil && (j.Pending.OpenVPN.Target.HasSites() || j.Pending.OpenVPN.Previous.HasSites()) {
		j.Version = max(j.Version, 26)
	}
	if j.FirewallConfig.HasL7Hosts() || (j.Pending != nil && j.Pending.FirewallConfig.HasL7Hosts()) {
		j.Version = max(j.Version, 25)
	}
	if j.FirewallConfig.HasPackedIPv6() || (j.Pending != nil && j.Pending.FirewallConfig.HasPackedIPv6()) {
		j.Version = max(j.Version, 24)
	}
	if j.FirewallConfig.HasPacked() || (j.Pending != nil && j.Pending.FirewallConfig.HasPacked()) || j.FirewallConfig.HasL7() || (j.Pending != nil && j.Pending.FirewallConfig.HasL7()) {
		j.Version = max(j.Version, 23)
	}
	if j.FirewallConfig.RequiresRuleV22() || (j.Pending != nil && j.Pending.FirewallConfig.RequiresRuleV22()) {
		j.Version = max(j.Version, 22)
	}
	if j.FirewallConfig.RequiresRuleV21() || (j.Pending != nil && j.Pending.FirewallConfig.RequiresRuleV21()) {
		j.Version = max(j.Version, 21)
	}
	// Older agents do not understand the profile label namespace or listeners.
	if j.FirewallConfig.RequiresRuleV20() || (j.Pending != nil && j.Pending.FirewallConfig.RequiresRuleV20()) {
		j.Version = max(j.Version, 20)
	}
	// Older agents must not interpret a packed list as an empty filter.
	if j.XDPConfirmed != nil && j.XDPConfirmed.Feed != nil && j.XDPConfirmed.Feed.UsesPackedIPs() ||
		j.FirewallConfig != nil && j.FirewallConfig.SecurityFeed != nil && j.FirewallConfig.SecurityFeed.UsesPackedIPs() ||
		j.Pending != nil && ((j.Pending.XDP != nil && j.Pending.XDP.Target.Feed != nil && j.Pending.XDP.Target.Feed.UsesPackedIPs()) ||
			(j.Pending.FirewallConfig != nil && j.Pending.FirewallConfig.SecurityFeed != nil && j.Pending.FirewallConfig.SecurityFeed.UsesPackedIPs())) {
		j.Version = max(j.Version, 15)
	}
	// Do not multiply indentation overhead for hundreds of thousands of
	// domain names in confirmed, previous and proposed service snapshots.
	var raw []byte
	var err error
	if (j.ServicesConfirmed != nil && j.ServicesConfirmed.DNS.SecurityFeed != nil) ||
		(j.Pending != nil && j.Pending.Services != nil && j.Pending.Services.Target.DNS.SecurityFeed != nil) {
		raw, err = json.Marshal(j)
	} else {
		raw, err = json.MarshalIndent(j, "", "  ")
	}
	if err != nil {
		return err
	}
	if len(raw) > journalLimit {
		return errors.New("journal exceeds 96 MiB")
	}
	return d.write(raw)
}
func (d *diskJournal) write(raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(d.path), ".journal-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, d.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(d.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

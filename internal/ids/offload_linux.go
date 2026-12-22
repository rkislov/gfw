package ids

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/safchain/ethtool"
)

// Only AF_PACKET needs these features disabled. Leave checksum handling,
// VLAN tags and XDP to the OS. Remember only requested bits we change.
var captureFeatures = []string{
	"rx-gro", "rx-lro", "tx-generic-segmentation", "tx-scatter-gather",
	"tx-scatter-gather-fraglist", "tx-tcp-segmentation", "tx-tcp6-segmentation",
	"tx-tcp-ecn-segmentation", "tx-tcp-mangleid-segmentation", "tx-tcp-accecn-segmentation",
}

type offloadState struct {
	Name    string
	Index   int
	MAC     string
	Restore map[string]bool
}

func offloadChanges(features map[string]ethtool.FeatureState) (map[string]bool, map[string]bool) {
	before, after := map[string]bool{}, map[string]bool{}
	for _, name := range captureFeatures {
		f := features[name]
		if f.Available && !f.NeverChanged && f.Active && f.Requested {
			before[name] = true
			after[name] = false
		}
	}
	return before, after
}

// The journal lives in the locked root-owned runtime directory across
// agent crashes. Commit it before the first ioctl, even for multiple NICs.
func (r *Runtime) configureOffloads(c Config) error {
	names := c.Interfaces
	if c.Inline() {
		names = c.Passive
	}
	if !c.Enabled || len(names) == 0 {
		return nil
	}
	e, err := ethtool.NewEthtool()
	if err != nil {
		return err
	}
	defer e.Close()
	var states []offloadState
	var changes []map[string]bool
	for _, name := range names {
		link, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		features, err := e.FeaturesWithState(name)
		if err != nil {
			return fmt.Errorf("IDS: ethtool %s: %w", name, err)
		}
		before, after := offloadChanges(features)
		if len(before) == 0 {
			continue
		}
		states = append(states, offloadState{name, link.Index, link.HardwareAddr.String(), before})
		changes = append(changes, after)
	}
	if len(states) == 0 {
		return nil
	}
	path := filepath.Join(r.work, "offloads.json")
	data, err := json.Marshal(states)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path+".tmp", data, 0600); err != nil {
		return err
	}
	if err = os.Rename(path+".tmp", path); err != nil {
		return err
	}
	for i, s := range states {
		if err = e.Change(s.Name, changes[i]); err != nil {
			return fmt.Errorf("IDS: отключение offload %s: %w", s.Name, err)
		}
		active, err := e.FeaturesWithState(s.Name)
		if err != nil {
			return err
		}
		for name := range changes[i] {
			if active[name].Active {
				return fmt.Errorf("IDS: %s не отключил %s", s.Name, name)
			}
		}
	}
	return nil
}

func restoreOffloads(work string) error {
	path := filepath.Join(work, "offloads.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var states []offloadState
	if err = json.Unmarshal(data, &states); err != nil {
		return err
	}
	e, err := ethtool.NewEthtool()
	if err != nil {
		return err
	}
	defer e.Close()
	var failed error
	for _, s := range states {
		// Never apply a stale snapshot to a replacement NIC with the same name.
		link, err := net.InterfaceByIndex(s.Index)
		if err != nil || link.HardwareAddr.String() != s.MAC {
			continue
		}
		if err = e.Change(link.Name, s.Restore); err != nil {
			failed = errors.Join(failed, fmt.Errorf("IDS: восстановление offload %s: %w", link.Name, err))
		}
	}
	if failed != nil {
		return failed
	}
	return os.Remove(path)
}

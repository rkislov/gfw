package ids

import (
	"github.com/safchain/ethtool"
	"testing"
)

func TestOffloadsPreserveUnrelatedAndFixed(t *testing.T) {
	enabled := ethtool.FeatureState{Active: true, Requested: true, Available: true}
	restore, change := offloadChanges(map[string]ethtool.FeatureState{
		"rx-gro": enabled, "tx-checksum-ip-generic": enabled,
		"rx-lro":               {Active: true, Requested: true, NeverChanged: true, Available: true},
		"tx-tcp-segmentation":  {Active: true, Requested: false, Available: true},
		"tx-tcp6-segmentation": {Active: false, Requested: true, Available: true},
	})
	if len(restore) != 1 || len(change) != 1 || !restore["rx-gro"] || change["rx-gro"] {
		t.Fatal(restore, change)
	}
	if _, ok := change["rx-gro"]; !ok {
		t.Fatal("missing GRO change")
	}
}

func TestIPSDoesNotManageOffloads(t *testing.T) {
	r := Runtime{}
	if err := r.configureOffloads(Config{Mode: "ips", Enabled: true, Interfaces: []string{"invalid-nic"}}); err != nil {
		t.Fatal(err)
	}
}

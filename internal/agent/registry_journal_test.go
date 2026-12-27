package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"testing"
)

func TestRegistryJournalVersion(t *testing.T) {
	d, err := openJournal(t.TempDir() + "/state")
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	data, err := policy.PackIPv6(append([]byte{128}, make([]byte, 16)...))
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Default()
	c.AddressGroups = []policy.AddressGroup{{Family: "ipv6", Sources: []policy.AddressSource{{Count: 1, Data: data}}}}
	for _, j := range []journal{{FirewallConfig: &c}, {Pending: &pending{FirewallConfig: &c}}} {
		if err = d.save(j); err != nil {
			t.Fatal(err)
		}
		got, err := d.load()
		if err != nil || got.Version != 24 {
			t.Fatal(got.Version, err)
		}
	}
}

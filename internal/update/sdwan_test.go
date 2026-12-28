package update

import (
	"github.com/rkislov/gfw/internal/netconfig"
	"testing"
)

func TestSDWANRemoval(t *testing.T) {
	empty := &netconfig.Config{}
	active := &netconfig.Config{MultiWAN: &netconfig.MultiWAN{Groups: []netconfig.GatewayGroup{{SDWAN: &netconfig.SDWAN{Strategy: "balance"}}}}}
	for _, s := range []sdwanUse{{}, {Enabled: true}, {Enabled: true, Confirmed: active}, {Enabled: true, Confirmed: empty, Pending: &struct{}{}}} {
		if s.check() == nil {
			t.Fatal(s)
		}
	}
	if err := (sdwanUse{Enabled: true, Confirmed: empty}).check(); err != nil {
		t.Fatal(err)
	}
	if bundled["sd-wan"] != &sdwanSHA || (packageManager{}).engine("sd-wan") != "" {
		t.Fatal("package binding")
	}
}

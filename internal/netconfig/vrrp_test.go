package netconfig

import (
	"os"
	"strings"
	"testing"
)

func TestVRRPPair(t *testing.T) {
	c := advancedExample()
	v := VRRP{"lan0", "10.2.0.1/24", "10.2.0.2", "10.2.0.254", 50, 150}
	c.VRRP = &v
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(v.daemon().config, "10.2.0.254/32 dev lan0 label lan0:gfwha") {
		t.Fatal(v)
	}
	d := Canonical(c)
	d.VRRP.ID = 4
	if v.ID != 50 {
		t.Fatal("aliased revision")
	}
	for _, bad := range []string{"10.2.0.255", "10.2.0.2", "10.2.0.8", "10.2.0.0", "10.3.0.11", "10.2.0.12\n"} {
		v.VIP = bad
		if Validate(c) == nil {
			t.Fatal(bad)
		}
	}
}
func TestVRRPLab(t *testing.T) {
	dir := os.Getenv("GFW_VRRP_LAB_DIR")
	if dir == "" {
		t.Skip("container lab only")
	}
	for name, v := range map[string]VRRP{"a": {"eth0", "172.30.239.2/24", "172.30.239.3", "172.30.239.254", 51, 150}, "b": {"eth0", "172.30.239.3/24", "172.30.239.2", "172.30.239.254", 51, 100}} {
		if err := v.validate(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name+".conf", []byte(v.daemon().config), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

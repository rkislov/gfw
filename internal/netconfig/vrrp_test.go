package netconfig

import (
	"os"
	"strings"
	"testing"
)

func TestVRRPPair(t *testing.T) {
	c := advancedExample()
	v := VRRP{false, false, "lan0", "10.2.0.1/24", "10.2.0.2", "10.2.0.254", 50, 150}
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
	for name, v := range map[string]VRRP{"a": {false, false, "eth0", "172.30.239.2/24", "172.30.239.3", "172.30.239.254", 51, 150}, "b": {false, false, "eth0", "172.30.239.3/24", "172.30.239.2", "172.30.239.254", 51, 100}} {
		if err := v.validate(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name+".conf", []byte(v.daemon().config), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHASyncJobs(t *testing.T) {
	v := VRRP{Interface: "eth0", Local: "192.0.2.1/24", Peer: "192.0.2.2", VIP: "192.0.2.3", ID: 50, Priority: 100, Conntrack: true, Witness: true}
	jobs := Advanced{VRRP: &v}.daemons(true)
	if len(jobs) != 2 || jobs[0].id != "conntrackd" || !strings.Contains(jobs[1].config, "init_fail") {
		t.Fatal(jobs)
	}
	if dir := os.Getenv("GFW_SYNC_LAB"); dir != "" {
		for _, d := range jobs {
			if err := os.WriteFile(dir+"/"+d.id+".conf", []byte(d.config), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestHAConnectionLab(t *testing.T) {
	dir := os.Getenv("GFW_CONNECTION_LAB")
	if dir == "" {
		t.Skip("container only")
	}
	for _, node := range []string{"a", "b"} {
		v := VRRP{Interface: "eth0", Local: "192.0.2.1/24", Peer: "192.0.2.2", VIP: "192.0.2.3", ID: 50, Priority: 150, Conntrack: true, Witness: os.Getenv("GFW_WITNESS_LAB") == "1"}
		if node == "b" {
			v.Local = "192.0.2.2/24"
			v.Peer = "192.0.2.1"
			v.Priority = 100
		}
		for _, d := range (Advanced{VRRP: &v}).daemons(true) {
			if err := os.WriteFile(dir+"/"+node+d.id+".conf", []byte(d.config), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

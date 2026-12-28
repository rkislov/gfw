package dataplane

import (
	"github.com/rkislov/gfw/internal/policy"
	"strings"
	"testing"
)

func sample() Config {
	return Config{Engine: "af-xdp", Inside: "192.0.2.1/24", Outside: "198.51.100.1/24", Policy: policy.Default()}
}
func TestPorts(t *testing.T) {
	c := sample()
	p, e := c.ports()
	if e != nil || len(p.Interfaces) != 2 || !strings.Contains(p.String(), "host-if fast1") || strings.Contains(p.String(), "eth0") {
		t.Fatal(p, e)
	}
	c.Inside = "198.51.100.7/25"
	if c.routes(&p) == nil {
		t.Fatal("overlap")
	}
	c = sample()
	c.Routes = []Route{{"0.0.0.0/0", "198.51.100.2\nquit"}}
	if c.routes(&p) == nil {
		t.Fatal("via")
	}
}
func TestDedicatedPCI(t *testing.T) {
	c := sample()
	c.Engine = "dpdk"
	for _, bad := range [][]string{nil, {"0000:01:00.0", "0000:01:00.0"}, {"0000:01:00.0", "0000:01:00.1 } no-pci"}} {
		c.PCI = bad
		if _, e := c.ports(); e == nil {
			t.Fatal(bad)
		}
	}
	c.PCI = []string{"0000:01:00.0", "0000:01:00.1"}
	p, e := c.ports()
	if e != nil || !strings.Contains(p.Startup, "name gfw1") {
		t.Fatal(p, e)
	}
}

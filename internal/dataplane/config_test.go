package dataplane

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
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

func TestUsableHosts(t *testing.T) {
	for _, host := range []string{"192.0.2.255/24", "192.0.2.3/30"} {
		c := sample()
		c.Inside = host
		if _, e := links(c); e == nil {
			t.Fatal(host)
		}
	}
	c := sample()
	c.Inside = "192.0.2.0/31"
	c.Routes = []Route{{"203.0.113.0/24", "192.0.2.1"}}
	if e := c.routes(&Plan{}); e != nil {
		t.Fatal(e)
	}
	c.Routes[0].Via = "198.51.100.255"
	if c.routes(&Plan{}) == nil {
		t.Fatal("broadcast gateway")
	}
}

func TestRouteGuard(t *testing.T) {
	c := sample()
	lan := Route{"10.0.0.0/8", "192.0.2.2"}
	wan := Route{"10.1.0.0/16", "198.51.100.2"}
	for _, routes := range [][]Route{{lan, wan}, {wan, lan}, {{"198.51.0.0/16", lan.Via}}} {
		c.Routes = routes
		if c.routes(&Plan{}) == nil {
			t.Fatal(routes)
		}
	}
	c.Routes = []Route{lan, {any4, wan.Via}}
	if e := c.routes(&Plan{}); e != nil {
		t.Fatal(e)
	}
}

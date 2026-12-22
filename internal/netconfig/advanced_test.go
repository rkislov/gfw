package netconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func advancedExample() Config {
	c := Empty()
	c.Interfaces = []Link{
		{Name: "wan0", Type: "physical", Up: true, MTU: 1500},
		{Name: "lan0", Type: "physical", Up: true, MTU: 1500, Addresses: []string{"10.2.0.1/24", "2001:db8:1::1/64", "10.2.0.8/32"}, VirtualIPs: []string{"10.2.0.8/32"}},
		{Name: "srv0", Type: "physical", Up: true, MTU: 1500, Addresses: []string{"10.3.0.1/24"}},
	}
	c.Uplink = &Uplink{"wan0", "dhcp", "", 105}
	c.NTP = &Clock{Servers: []string{"time.example.org", "192.0.2.12"}, Allow: "10.2.0.0/24"}
	c.Relay = &Relay{"lan0", "srv0", "10.3.0.2"}
	c.RA = []Advertisement{{"lan0", "2001:db8:1::/64"}}
	c.ARP = []Neighbor{{"lan0", "10.2.0.2", "02:00:00:00:00:02"}}
	c.Cards = []Card{{"wan0", true, false, true}}
	return c
}
func TestAdvancedRoundTrip(t *testing.T) {
	c := advancedExample()
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	if e := c.checkLinks(c.Map()); e != nil {
		t.Fatal(e)
	}
	buf, _ := json.Marshal(c)
	var after Config
	if e := json.Unmarshal(buf, &after); e != nil {
		t.Fatal(e)
	}
	if e := Validate(after); e != nil || !after.DHCP("wan0") || !after.Extended() {
		t.Fatal(e, string(buf))
	}
	yaml, e := renderNetplan(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"dhcp4: true", "use-dns: false", "route-metric: 105", "10.2.0.8/32"} {
		if !strings.Contains(yaml.Body, part) {
			t.Fatal(yaml.Body)
		}
	}
	if !strings.Contains(Render(c)["lan0"]["ipv4address"], "10.2.0.8/32") {
		t.Fatal("VIP missing from etcnet")
	}
	if len(c.daemons(true)) != 3 || len(c.daemons(false)) != 4 {
		t.Fatal("wrong DHCP owner")
	}
	clone := Canonical(c)
	clone.NTP.Servers[0] = "changed"
	clone.Uplink.Mode = "pppoe"
	clone.Interfaces[1].VirtualIPs[0] = "changed"
	clone.ARP[0].IP = "changed"
	if c.NTP.Servers[0] == "changed" || c.Uplink.Mode != "dhcp" || c.Interfaces[1].VirtualIPs[0] == "changed" || c.ARP[0].IP == "changed" {
		t.Fatal("mutation leaked to previous revision")
	}
}
func TestAdvancedInvalid(t *testing.T) {
	for label, change := range map[string]func(*Config){
		"static WAN":       func(c *Config) { c.Interfaces[0].Addresses = []string{"10.3.1.1/24"} },
		"unknown protocol": func(c *Config) { c.Uplink.Mode = "auto" },
		"duplicate ARP":    func(c *Config) { c.ARP = append(c.ARP, c.ARP[0]) },
		"multicast":        func(c *Config) { c.ARP[0].MAC = "01:00:00:00:00:01" },
		"RA host":          func(c *Config) { c.RA[0].Prefix = "2001:db8:1::2/64" },
		"public NTP":       func(c *Config) { c.NTP.Allow = "0.0.0.0/0" },
		"NTP config":       func(c *Config) { c.NTP.Servers[0] = "server\nallow all" },
		"relay loop":       func(c *Config) { c.Relay.Upstream = c.Relay.Interface },
		"ppp options":      func(c *Config) { c.Uplink.Mode = "pppoe"; c.Uplink.User = "a b" },
		"foreign VIP":      func(c *Config) { c.Interfaces[1].VirtualIPs[0] = "10.2.0.12/32" },
		"duplicate card":   func(c *Config) { c.Cards = append(c.Cards, c.Cards[0]) },
		"default route":    func(c *Config) { c.Routes = []Route{{"0.0.0.0/0", "10.3.0.2", "srv0", 90}} },
	} {
		t.Run(label, func(t *testing.T) {
			c := advancedExample()
			change(&c)
			if Validate(c) == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.ARP[0].IP = "10.2.0.1" },
		func(c *Config) { c.ARP[0].IP = "10.3.0.20" },
		func(c *Config) { c.RA[0].Prefix = "2001:db8:2::/64" },
		func(c *Config) { c.Relay.Interface = "wan0" },
	} {
		c := advancedExample()
		change(&c)
		if c.checkLinks(c.Map()) == nil {
			t.Fatal("wrong subnet or missing interface")
		}
	}
}
func TestUplinkReadiness(t *testing.T) {
	c := advancedExample()
	l := map[string]RuntimeLink{"wan0": {Link: Link{Up: true, Addresses: []string{"192.0.2.3/24"}}}}
	if c.Uplink.ready(l, nil) == nil {
		t.Fatal("confirmed without default route")
	}
	r := []RuntimeRoute{{Protocol: "dhcp", Route: Route{"0.0.0.0/0", "192.0.2.1", "wan0", 105}}}
	if e := c.Uplink.ready(l, r); e != nil {
		t.Fatal(e)
	}
	c.Uplink.Mode = "pppoe"
	c.Uplink.User = "test@example.org"
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	if c.Uplink.ready(l, r) == nil {
		t.Fatal("PPPoE used physical interface")
	}
	l[PPPName] = l["wan0"]
	r[0].Route.Interface = PPPName
	if e := c.Uplink.ready(l, r); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(strings.Join(c.daemons(true)[0].args, " "), "ifname gfwppp0 user test@example.org") {
		t.Fatal("missing pppd options")
	}
}

func TestServiceOnlyChangeDoesNotRestartWAN(t *testing.T) {
	before := advancedExample()
	for _, mode := range []string{"dhcp", "pppoe"} {
		before.Uplink.Mode = mode
		after := Canonical(before)
		after.NTP.Servers[0] = "clock.example.com"
		if !onlyServicesChanged(after, before) {
			t.Fatal("unrelated change would bounce WAN")
		}
		for _, native := range []bool{false, true} {
			jobs := changedJobs(after.daemons(native), before.daemons(native), true)
			if len(jobs) != 1 || jobs[0].id != "ntp" {
				t.Fatalf("unexpected jobs: %v", jobs)
			}
		}
		after.Uplink.Metric++
		if onlyServicesChanged(after, before) {
			t.Fatal("WAN change skipped")
		}
	}
}

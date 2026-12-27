package routing

import (
	"os"
	"strings"
	"testing"
)

func fixture() *Config {
	return &Config{Enabled: true, RouterID: "10.1.1.1", ASN: 65001, Paths: 4, NET: "49.0001.0000.0000.0001.00", Networks: []string{"192.0.2.0/24", "2001:db8:1::/64"},
		Groups: []Group{{"ISP", 65002}}, Peers: []Peer{{Address: "198.51.100.2", Group: "ISP", In: "IMPORT", BFD: true, Max: 100}, {Address: "2001:db8::1", ASN: 65001}},
		Links:        []Link{{Interface: "eth0", Protocol: "ospf", P2P: true, Cost: 42, BFD: true, Key: "HQ"}, {Interface: "eth1", Protocol: "ospf6", P2P: true, Passive: true, Cost: 30}, {Interface: "vpn0", Protocol: "isis", Passive: true}, {Interface: "lan0", Protocol: "rip", Passive: true}, {Interface: "lan1", Protocol: "ripng", Passive: true}},
		BFD:          []Session{{"198.51.100.2", "eth0", 300, 3}},
		Prefixes:     []Prefix{{"HQ", 10, "permit", "192.0.2.0/24", 28}},
		Maps:         []Map{{"IMPORT", 10, "permit", "HQ", "65001:12", 150}},
		Redistribute: []Redistribution{{"bgp", "connected", "IMPORT"}}}
}
func TestIntegrated(t *testing.T) {
	c := fixture()
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Daemons) != 7 {
		t.Fatal(p.Daemons)
	}
	for _, s := range []string{"neighbor 198.51.100.2 route-map GFW_DENY out", "neighbor 2001:db8::1 route-map GFW_DENY in", "redistribute connected route-map IMPORT", "network 2001:db8:1::/64", "ip ospf area 0.0.0.0"} {
		if !strings.Contains(p.Text, s) {
			t.Error(s)
		}
	}
	if name := os.Getenv("GFW_FRR_TEST_FILE"); name != "" {
		if err := os.WriteFile(name, []byte(strings.ReplaceAll(p.Text, "@HQ@", "testkey")), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func TestReject(t *testing.T) {
	for i, mutate := range []func(*Config){func(c *Config) { c.Peers[0].In = "missing" }, func(c *Config) { c.Peers[0].Address = "1.1.1.1\nexit" }, func(c *Config) { c.Links[0].Interface = "a b" }, func(c *Config) { c.Maps[0].Community = "1:99999" }, func(c *Config) { c.Prefixes[0].Network = "10.1.0.1/24" }, func(c *Config) { c.Redistribute[0].Map = "" }, func(c *Config) { c.Links[0].Key = "../k" }} {
		c := fixture()
		mutate(c)
		if _, e := Compile(c); e == nil {
			t.Error(i)
		}
	}
}

func TestRouterPair(t *testing.T) {
	lan := []string{"192.0.2.0/24", "203.0.113.0/24"}
	addr := []string{"198.51.100.1", "198.51.100.2"}
	lan6 := []string{"2001:db8:1::/64", "2001:db8:2::/64"}
	addr6 := []string{"2001:db8::1", "2001:db8::2"}
	for i, side := range []string{"left", "right"} {
		c := &Config{Enabled: true, RouterID: addr[i], ASN: 65001, Networks: []string{lan[i]},
			Links:    []Link{{Interface: "eth1", Protocol: "ospf", P2P: true}},
			Peers:    []Peer{{Address: addr[1-i], ASN: 65002, In: "IMPORT", Out: "EXPORT", BFD: true}},
			Prefixes: []Prefix{{"LOCAL", 10, "permit", lan[i], 0}, {"REMOTE", 10, "permit", lan[1-i], 0}},
			Maps:     []Map{{Name: "IMPORT", Seq: 10, Action: "permit", Prefix: "REMOTE"}, {Name: "EXPORT", Seq: 10, Action: "permit", Prefix: "LOCAL"}},
		}
		if i == 1 {
			c.ASN, c.Peers[0].ASN = 65002, 65001
		}
		c.Networks = append(c.Networks, lan6[i])
		c.Links = append(c.Links, Link{Interface: "eth1", Protocol: "ospf6", P2P: true})
		c.Peers = append(c.Peers, Peer{Address: addr6[1-i], ASN: c.Peers[0].ASN, In: "IMPORT6", Out: "EXPORT6"})
		c.Prefixes = append(c.Prefixes, Prefix{"LOCAL6", 10, "permit", lan6[i], 0}, Prefix{"REMOTE6", 10, "permit", lan6[1-i], 0})
		c.Maps = append(c.Maps, Map{Name: "IMPORT6", Seq: 10, Action: "permit", Prefix: "REMOTE6"}, Map{Name: "EXPORT6", Seq: 10, Action: "permit", Prefix: "LOCAL6"})
		p, err := Compile(c)
		if err != nil {
			t.Fatal(err)
		}
		if dir := os.Getenv("GFW_FRR_LAB_DIR"); dir != "" {
			if err = os.WriteFile(dir+"/"+side+".conf", []byte(p.Text), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

package proxy

import (
	"strings"
	"testing"
)

func example() Config {
	return Config{Enabled: true, Pools: []Pool{{"shop", "roundrobin"}, {"media", "leastconn"}},
		Servers:   []Server{{"one", "shop", "192.0.2.1", 80, 2, false}, {"two", "media", "2001:db8::2", 8000, 1, false}},
		Frontends: []Frontend{{"site", "192.0.2.10", 443, "https", "shop.example.org", "shop", "shop"}},
		Routes:    []Route{{"site", "/images/", "media"}}}
}
func TestNativeTemplates(t *testing.T) {
	for _, engine := range []string{"nginx", "haproxy"} {
		text, err := example().Render(engine)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"/var/lib/gfw-" + engine + "/tls/shop.pem", "/images/", "[2001:db8::2]:8000", "pool_shop", "pool_media", "shop.example.org"} {
			if !strings.Contains(text, s) {
				t.Fatal(engine, s)
			}
		}
		for _, change := range []func(*Config){
			func(c *Config) { c.Servers[0].Weight = 257 },
			func(c *Config) { c.Servers[0].Backup = true },
			func(c *Config) { c.Frontends[0].Address = "0.0.0.0" },
			func(c *Config) { c.Frontends[0].Port = 22 },
			func(c *Config) { c.Frontends[0].Port = 8443 },
			func(c *Config) { c.Frontends[0].Host = "a\nb" },
			func(c *Config) { c.Frontends[0].Certificate = "../cert" },
			func(c *Config) { c.Servers[0].Address = "169.254.169.254" },
			func(c *Config) { c.Routes[0].Path = "/bad;" },
			func(c *Config) { c.Routes[0].Pool = "missing" },
			func(c *Config) { c.Pools[0].Name = "a b" },
			func(c *Config) { c.Frontends = append(c.Frontends, c.Frontends[0]) },
		} {
			c := example()
			change(&c)
			if raw, err := c.Render(engine); err == nil || raw != "" {
				t.Fatalf("invalid input accepted: %+v", c)
			}
		}
	}
}
func TestTCPOnlyHAProxy(t *testing.T) {
	c := example()
	c.Frontends[0] = Frontend{Name: "tcp", Address: "192.0.2.10", Mode: "tcp", Port: 443, Pool: "shop"}
	if c.Validate("haproxy") == nil {
		t.Fatal("route without HTTP site")
	}
	c.Routes = nil
	raw, e := c.Render("haproxy")
	if e != nil || strings.Count(raw, "mode tcp") != 2 || c.Validate("nginx") == nil {
		t.Fatal(raw, e)
	}
}

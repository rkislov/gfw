package proxy

import (
	"strings"
	"testing"
)

func example() Config {
	return Config{Enabled: true, Pools: []Pool{{Name: "shop", Algorithm: "roundrobin"}, {Name: "media", Algorithm: "leastconn"}},
		Servers:   []Server{{Name: "one", Pool: "shop", Address: "192.0.2.1", Port: 80, Weight: 2}, {Name: "two", Pool: "media", Address: "2001:db8::2", Port: 8000, Weight: 1}},
		Frontends: []Frontend{{Name: "site", Address: "192.0.2.10", Port: 443, Mode: "https", Host: "shop.example.org", Certificate: "shop", Pool: "shop"}},
		Routes:    []Route{{Frontend: "site", Path: "/images/", Pool: "media"}}}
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
func TestTCPBackends(t *testing.T) {
	c := example()
	c.Frontends[0] = Frontend{Name: "tcp", Address: "192.0.2.10", Mode: "tcp", Port: 443, Pool: "shop"}
	if c.Validate("haproxy") == nil {
		t.Fatal("route without HTTP site")
	}
	c.Routes = nil
	raw, e := c.Render("haproxy")
	if e != nil || strings.Count(raw, "mode tcp") != 2 || c.Validate("nginx") != nil {
		t.Fatal(raw, e)
	}
}

func TestHAConditions(t *testing.T) {
	c := example()
	c.Checks = []Check{{Name: "web", Type: "http", Path: "/live", Status: 204, Rise: 2, Fall: 3, Interval: 5}}
	c.Pools[0].Check = "web"
	c.Pools[0].Stick = 30
	c.ACLs = []ACL{{Name: "office", Type: "src", Value: "192.0.2.0/24\n2001:db8::/32"}}
	c.Routes = append(c.Routes, Route{Frontend: "site", Action: "deny", ACL: "office", Invert: true})
	s, e := c.Render("haproxy")
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"http-check expect status 204", "check inter 5s fall 3 rise 2", "acl rule_office src 192.0.2.0/24 2001:db8::/32", "http-request deny unless rule_office", "stick on src", "mode 600 level user"} {
		if !strings.Contains(s, part) {
			t.Fatal(part, s)
		}
	}
	if strings.Index(s, "deny unless rule_office") > strings.Index(s, "use_backend") {
		t.Fatal("deny after backend selection")
	}
	for _, bad := range []string{"0.0.0.0/0\nlisten", "192.0.2.10/24", "-f /tmp/bad", "", "::ffff:192.0.2.1/128"} {
		c.ACLs[0].Value = bad
		if c.Validate("haproxy") == nil {
			t.Fatal(bad)
		}
	}
}

func TestNGINXProfiles(t *testing.T) {
	c := example()
	c.Headers = []Headers{{Name: "safe", HSTS: 86400, Frame: "DENY", Nosniff: true}}
	c.Limits = []Limit{{Name: "web", Rate: 20, Burst: 10, Connections: 15}}
	c.ACLs = []ACL{{Name: "lan", Type: "allow", Value: "10.0.0.0/8"}}
	f := &c.Frontends[0]
	f.Headers, f.Limit, f.ACL = "safe", "web", "lan"
	c.Routes[0].Rewrite = "/files/"
	c.Routes = append(c.Routes, Route{Frontend: "site", Path: "/", Action: "deny"})
	c.Pools[1].TLSName = "media.example.org"
	raw, e := c.Render("nginx")
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"allow 10.0.0.0/8;", "deny all;", "max-age=86400", "limit_req zone=q_web burst=10", "proxy_ssl_verify on", "https://pool_media/files/", "return 403;"} {
		if !strings.Contains(raw, part) {
			t.Fatal(part, raw)
		}
	}
	if strings.Count(raw, "location / {") != 1 {
		t.Fatal("duplicate root")
	}
	for _, change := range []func(*Config){
		func(x *Config) { x.Servers[0].Disabled = true },
		func(x *Config) { x.Pools[0].TLSName = "x; return 404" },
		func(x *Config) { x.Routes[0].Rewrite = "/a\n" },
		func(x *Config) { x.Frontends[0].Limit = "unknown" },
		func(x *Config) { x.Headers[0].Frame = "invalid" },
		func(x *Config) { x.Settings.Body = 999999 },
	} {
		change(&c)
		if raw, e := c.Render("nginx"); e == nil || raw != "" {
			t.Fatal(raw)
		}
		c = example()
		c.Headers = []Headers{{Name: "safe"}}
	}
}
func TestStreamsAndHostBinds(t *testing.T) {
	c := example()
	c.Routes = nil
	c.Frontends = []Frontend{{Name: "dns", Mode: "udp", Pool: "shop", Address: "192.0.2.1", Port: 1053}, {Name: "tcp", Mode: "tcp", Pool: "media", Address: "192.0.2.1", Port: 8080}}
	raw, e := c.Render("nginx")
	if e != nil || !strings.Contains(raw, "udp reuseport") || !strings.Contains(raw, "stream {") {
		t.Fatal(raw, e)
	}
	if c.Validate("haproxy") == nil {
		t.Fatal("unexpected UDP")
	}
	c = example()
	f := c.Frontends[0]
	f.Name = "other"
	f.Host = "another.example.org"
	c.Frontends = append(c.Frontends, f)
	if c.Validate("nginx") != nil || c.Validate("haproxy") == nil {
		t.Fatal("named virtual hosts")
	}
	c.Frontends[1].Host = strings.ToUpper(c.Frontends[0].Host)
	if c.Validate("nginx") == nil {
		t.Fatal("duplicate host")
	}
}

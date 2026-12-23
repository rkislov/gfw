// Package proxy defines the bounded configuration shared by the panel and
// optional native proxy packages. Raw directives never cross the API.
package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type Config struct {
	Enabled   bool       `json:"enabled"`
	Pools     []Pool     `json:"pools"`
	Servers   []Server   `json:"servers"`
	Frontends []Frontend `json:"frontends"`
	Routes    []Route    `json:"routes"`
}
type Pool struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
}
type Server struct {
	Name    string `json:"name"`
	Pool    string `json:"pool"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Weight  int    `json:"weight"`
	Backup  bool   `json:"backup"`
}
type Frontend struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Mode        string `json:"mode"`
	Host        string `json:"host"`
	Certificate string `json:"certificate"`
	Pool        string `json:"pool"`
}
type Route struct {
	Frontend string `json:"frontend"`
	Path     string `json:"path"`
	Pool     string `json:"pool"`
}

var (
	id   = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,47}$")
	dns  = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
	path = regexp.MustCompile("^/[a-zA-Z0-9_./-]{1,160}$")
)

func ValidEngine(e string) bool          { return e == "nginx" || e == "haproxy" }
func address(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }
func validIP(ip string) bool {
	a, e := netip.ParseAddr(ip)
	return e == nil && a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" && a.String() == ip
}

func (c Config) Validate(engine string) error {
	if !ValidEngine(engine) || len(c.Pools) > 64 || len(c.Servers) > 256 || len(c.Frontends) > 64 || len(c.Routes) > 256 {
		return errors.New("проверьте тип пакета и размер списков")
	}
	if c.Enabled && len(c.Frontends) == 0 {
		return errors.New("добавьте точку входа")
	}
	pools := map[string]bool{}
	for _, p := range c.Pools {
		if !id.MatchString(p.Name) || pools[p.Name] || (p.Algorithm != "roundrobin" && p.Algorithm != "leastconn") {
			return errors.New("проверьте имя и алгоритм пула")
		}
		pools[p.Name] = true
	}
	primary, names := map[string]bool{}, map[string]bool{}
	for _, s := range c.Servers {
		if !id.MatchString(s.Name) || names[s.Name] || !pools[s.Pool] || !validIP(s.Address) || s.Port < 1 || s.Port > 65535 || s.Weight < 1 || s.Weight > 256 {
			return errors.New("проверьте уникальность имени, пул, IP, порт и вес сервера")
		}
		names[s.Name] = true
		if !s.Backup {
			primary[s.Pool] = true
		}
	}
	modes := map[string]string{}
	binds := map[string]bool{}
	for _, f := range c.Frontends {
		bind := address(f.Address, f.Port)
		if !id.MatchString(f.Name) || modes[f.Name] != "" || !validIP(f.Address) || f.Port < 1 || f.Port > 65535 || f.Port == 22 || f.Port == 8443 || binds[bind] {
			return errors.New("проверьте имя и локальный IP с портом. Порты 22 и 8443 зарезервированы")
		}
		if f.Mode != "http" && f.Mode != "https" && !(engine == "haproxy" && f.Mode == "tcp") {
			return errors.New("неподдерживаемый режим")
		}
		if (f.Mode == "https" && !id.MatchString(f.Certificate)) || (f.Mode != "https" && f.Certificate != "") {
			return errors.New("для HTTPS укажите имя PEM без расширения")
		}
		if f.Host != "" {
			if len(f.Host) > 253 || f.Mode == "tcp" {
				return errors.New("проверьте имя сайта")
			}
			for _, label := range strings.Split(f.Host, ".") {
				if !dns.MatchString(label) {
					return errors.New("нужно доменное имя сайта")
				}
			}
		}
		if !primary[f.Pool] {
			return errors.New("для точки входа нужен пул с основным сервером")
		}
		mode := "http"
		if f.Mode == "tcp" {
			mode = "tcp"
		}
		modes[f.Name] = mode
		binds[bind] = true
	}
	uses := map[string]string{}
	for _, f := range c.Frontends {
		if uses[f.Pool] != "" && uses[f.Pool] != modes[f.Name] {
			return errors.New("для TCP и HTTP нужны разные пулы")
		}
		uses[f.Pool] = modes[f.Name]
	}
	paths := map[string]bool{}
	for _, r := range c.Routes {
		if !path.MatchString(r.Path) || strings.Contains(r.Path, "..") || strings.Contains(r.Path, "//") || paths[r.Frontend+r.Path] || modes[r.Frontend] != "http" || !primary[r.Pool] || uses[r.Pool] == "tcp" {
			return errors.New("проверьте уникальный префикс пути, HTTP-сайт и целевой пул")
		}
		paths[r.Frontend+r.Path] = true
	}
	return nil
}

// Validate every string before inserting it into native syntax.
func (c Config) Render(engine string) (string, error) {
	if e := c.Validate(engine); e != nil {
		return "", e
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if engine == "nginx" {
		line("worker_processes 1;\npid nginx.pid;\nerror_log stderr warn;\nevents {}\nhttp {\n access_log off;")
		for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
			line(" %s_temp_path %s_temp;", kind, kind)
		}
		line(" proxy_set_header Host $host;\n proxy_set_header X-Forwarded-For $remote_addr;\n proxy_set_header X-Forwarded-Proto $scheme;\n proxy_connect_timeout 5s;")
	} else {
		line("global\n maxconn 4096\ndefaults\n timeout connect 5s\n timeout client 60s\n timeout server 60s")
	}
	for _, p := range c.Pools {
		var servers []Server
		for _, s := range c.Servers {
			if s.Pool == p.Name {
				servers = append(servers, s)
			}
		}
		if len(servers) == 0 {
			continue
		}
		if engine == "nginx" {
			line(" upstream pool_%s {", p.Name)
			if p.Algorithm == "leastconn" {
				line("  least_conn;")
			}
		} else {
			mode := "http"
			for _, f := range c.Frontends {
				if f.Pool == p.Name && f.Mode == "tcp" {
					mode = "tcp"
				}
			}
			line("backend pool_%s\n mode %s\n balance %s", p.Name, mode, p.Algorithm)
		}
		for _, s := range servers {
			backup := ""
			if s.Backup {
				backup = " backup"
			}
			if engine == "nginx" {
				line("  server %s weight=%d max_fails=2 fail_timeout=10s%s;", address(s.Address, s.Port), s.Weight, backup)
			} else {
				line(" server srv_%s %s weight %d check inter 3s fall 2 rise 2%s", s.Name, address(s.Address, s.Port), s.Weight, backup)
			}
		}
		if engine == "nginx" {
			line(" }")
		}
	}
	for _, f := range c.Frontends {
		bind := address(f.Address, f.Port)
		pem := "/var/lib/gfw-" + engine + "/tls/" + f.Certificate + ".pem"
		if engine == "nginx" {
			line(" server {")
			if f.Mode == "https" {
				line("  listen %s ssl;\n  ssl_certificate %s;\n  ssl_certificate_key %s;", bind, pem, pem)
			} else {
				line("  listen %s;", bind)
			}
			if f.Host != "" {
				line("  server_name %s;\n  if ($host != %s) { return 421; }", f.Host, f.Host)
			}
			line("  location / { proxy_pass http://pool_%s; }", f.Pool)
			for _, r := range c.Routes {
				if r.Frontend == f.Name {
					line("  location %s { proxy_pass http://pool_%s; }", r.Path, r.Pool)
				}
			}
			line(" }")
		} else {
			mode := "http"
			if f.Mode == "tcp" {
				mode = "tcp"
			}
			line("frontend site_%s\n mode %s", f.Name, mode)
			if f.Mode == "https" {
				line(" bind %s ssl crt %s ssl-min-ver TLSv1.2", bind, pem)
			} else {
				line(" bind %s", bind)
			}
			if mode == "http" {
				if f.Host != "" {
					line(" http-request deny unless { hdr(host),lower,field(1,:) -i %s }", f.Host)
				}
				line(" http-request set-header X-Forwarded-For %%[src]\n http-request set-header X-Forwarded-Proto %s", f.Mode)
				for _, r := range c.Routes {
					if r.Frontend == f.Name {
						line(" use_backend pool_%s if { path_beg %s }", r.Pool, r.Path)
					}
				}
			}
			line(" default_backend pool_%s", f.Pool)
		}
	}
	if engine == "nginx" {
		line("}")
	}
	return b.String(), nil
}

package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

type writer struct{ strings.Builder }

func (w *writer) line(s string, args ...any) { fmt.Fprintf(&w.Builder, s+"\n", args...) }
func def(n, d int) int {
	if n == 0 {
		return d
	}
	return n
}
func (c Config) Render(engine string) (string, error) {
	if e := c.Validate(engine); e != nil {
		return "", e
	}
	var w writer
	if engine == "nginx" {
		c.nginx(&w)
	} else {
		c.haproxy(&w)
	}
	return w.String(), nil
}
func (c Config) pool(name string) Pool {
	for _, p := range c.Pools {
		if p.Name == name {
			return p
		}
	}
	return Pool{}
}
func (c Config) members(name string) []Server {
	var out []Server
	for _, s := range c.Servers {
		if s.Pool == name && !s.Disabled {
			out = append(out, s)
		}
	}
	return out
}
func (c Config) nginx(w *writer) {
	l, s := w.line, c.Settings
	streams := map[string]bool{}
	for _, f := range c.Frontends {
		if one(f.Mode, "tcp", "udp") {
			streams[f.Pool] = true
		}
	}
	l("worker_processes %d;\npid nginx.pid;\nerror_log stderr warn;\nevents { worker_connections %d; }", def(s.Workers, 1), def(s.Connections, 512))
	groups := func(stream bool) {
		for _, p := range c.Pools {
			if streams[p.Name] != stream {
				continue
			}
			members := c.members(p.Name)
			if len(members) == 0 {
				continue
			}
			l(" upstream pool_%s {", p.Name)
			switch p.Algorithm {
			case "source":
				if stream {
					l("  hash $remote_addr consistent;")
				} else {
					l("  ip_hash;")
				}
			case "leastconn":
				l("  least_conn;")
			}
			for _, v := range members {
				opt := ""
				if v.MaxConn > 0 {
					opt = fmt.Sprintf(" max_conns=%d", v.MaxConn)
				}
				if v.Backup {
					opt += " backup"
				}
				l("  server %s weight=%d max_fails=%d fail_timeout=%ds%s;", address(v.Address, v.Port), v.Weight, def(v.Failures, 2), def(v.FailTimeout, 10), opt)
			}
			if p.Keepalive > 0 {
				l("  keepalive %d;", p.Keepalive)
			}
			l(" }")
		}
	}
	if len(streams) > 0 {
		l("stream {\n proxy_connect_timeout %ds;\n proxy_timeout %ds;", def(s.Connect, 5), def(s.Server, 600))
		if s.Logging {
			l(" log_format gfw_stream 'GFW $remote_addr $protocol $status $bytes_sent';\n access_log /dev/stdout gfw_stream;")
		}
		groups(true)
		for _, f := range c.Frontends {
			if !streams[f.Pool] {
				continue
			}
			udp := ""
			if f.Mode == "udp" {
				udp = " udp reuseport"
			}
			l(" server { listen %s%s; proxy_pass pool_%s; }", address(f.Address, f.Port), udp, f.Pool)
		}
		l("}")
	}
	l("http {")
	if s.Logging {
		l(" log_format gfw 'GFW $remote_addr $request_method $status $body_bytes_sent';\n access_log /dev/stdout gfw;")
	} else {
		l(" access_log off;")
	}
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		l(" %s_temp_path %s_temp;", kind, kind)
	}
	l(" proxy_connect_timeout %ds;\n proxy_read_timeout %ds;\n proxy_send_timeout %ds;\n client_body_timeout %ds;\n keepalive_timeout %ds;\n client_max_body_size %dm;", def(s.Connect, 5), def(s.Server, 60), def(s.Server, 60), def(s.Client, 60), def(s.Keepalive, 75), def(s.Body, 1))
	if s.Gzip {
		l(" gzip on;\n gzip_types text/plain text/css application/json application/javascript;")
	}
	if s.HideVersion {
		l(" server_tokens off;")
	}
	for _, v := range c.Limits {
		l(" limit_req_zone $binary_remote_addr zone=q_%s:1m rate=%dr/s;", v.Name, v.Rate)
		if v.Connections > 0 {
			l(" limit_conn_zone $binary_remote_addr zone=c_%s:1m;", v.Name)
		}
	}
	if s.CacheMiB > 0 {
		l(" proxy_cache_path cache levels=1:2 keys_zone=public_web:2m max_size=%dm inactive=30m use_temp_path=off;", s.CacheMiB)
		l(` map $http_authorization $with_auth { default 1; "" 0; }
 map $http_cookie $with_cookie { default 1; "" 0; }
 map $upstream_http_cache_control $private_response { default 1; ~*(^|,)\s*public\s*(,|$) 0; }
 map $upstream_status $not_ok { default 1; 200 0; }`)
	}
	groups(false)
	for _, f := range c.Frontends {
		if streams[f.Pool] {
			continue
		}
		l(" server {")
		ssl := ""
		if f.Mode == "https" {
			ssl = " ssl"
			if f.HTTP2 {
				ssl += " http2"
			}
		}
		l("  listen %s%s;", address(f.Address, f.Port), ssl)
		if f.Mode == "https" {
			pem := "/var/lib/gfw-nginx/tls/" + f.Certificate + ".pem"
			l("  ssl_certificate %s;\n  ssl_certificate_key %s;", pem, pem)
		}
		if f.Host != "" {
			l("  server_name %s;\n  if ($host != %s) { return 421; }", f.Host, strings.ToLower(f.Host))
		}
		for _, a := range c.ACLs {
			if a.Name != f.ACL {
				continue
			}
			for _, n := range networkList(a.Value) {
				l("  %s %s;", a.Type, n)
			}
			if a.Type == "allow" {
				l("  deny all;")
			}
		}
		for _, v := range c.Limits {
			if v.Name != f.Limit {
				continue
			}
			opt := ""
			if v.Burst > 0 {
				opt = fmt.Sprintf(" burst=%d nodelay", v.Burst)
			}
			l("  limit_req zone=q_%s%s;\n  limit_req_status 429;", v.Name, opt)
			if v.Connections > 0 {
				l("  limit_conn c_%s %d;\n  limit_conn_status 429;", v.Name, v.Connections)
			}
		}
		for _, v := range c.Headers {
			if v.Name != f.Headers {
				continue
			}
			if v.Frame != "" {
				l("  add_header X-Frame-Options %s always;", v.Frame)
			}
			if v.Nosniff {
				l("  add_header X-Content-Type-Options nosniff always;")
			}
			if v.Referrer != "" {
				l("  add_header Referrer-Policy %s always;", v.Referrer)
			}
			if v.HSTS > 0 && f.Mode == "https" {
				l("  add_header Strict-Transport-Security 'max-age=%d' always;", v.HSTS)
			}
		}
		root := false
		for _, r := range c.Routes {
			if r.Frontend == f.Name {
				root = root || r.Path == "/" && !r.Exact
				c.location(w, f, r)
			}
		}
		if !root {
			c.location(w, f, Route{Path: "/", Pool: f.Pool})
		}
		l(" }")
	}
	l("}")
}
func (c Config) location(w *writer, f Frontend, r Route) {
	l := w.line
	match := ""
	if r.Exact {
		match = "= "
	}
	l("  location %s%s {", match, r.Path)
	switch r.Action {
	case "deny":
		l("   return 403;")
	case "redirect":
		l("   return 301 https://%s$request_uri;", f.Host)
	default:
		p := c.pool(r.Pool)
		proto := "http"
		if p.TLSName != "" {
			proto = "https"
			l("   proxy_ssl_verify on;\n   proxy_ssl_server_name on;\n   proxy_ssl_name %s;\n   proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n   proxy_ssl_verify_depth 6;", p.TLSName)
		}
		l("   proxy_set_header Host $host;\n   proxy_set_header X-Forwarded-For $remote_addr;\n   proxy_set_header X-Forwarded-Proto $scheme;")
		if r.Cache > 0 {
			// Invalidate cache keys after an upstream change or a path rewrite.
			data, _ := json.Marshal([]any{f, r, p, c.members(p.Name)})
			l("   proxy_cache public_web;\n   proxy_cache_key '%x|$scheme|$host|$request_uri';", sha256.Sum256(data))
			l("   proxy_cache_valid 200 %ds;\n   proxy_cache_bypass $with_auth $with_cookie;\n   proxy_no_cache $with_auth $with_cookie $private_response $not_ok;\n   proxy_cache_lock on;", r.Cache)
		}
		if r.Websocket {
			l("   proxy_http_version 1.1;\n   proxy_set_header Upgrade $http_upgrade;\n   proxy_set_header Connection upgrade;")
		} else if p.Keepalive > 0 {
			l("   proxy_http_version 1.1;\n   proxy_set_header Connection '';")
		}
		l("   proxy_pass %s://pool_%s%s;", proto, p.Name, r.Rewrite)
	}
	l("  }")
}
func (c Config) haproxy(w *writer) {
	l, s := w.line, c.Settings
	l("global\n stats socket /var/lib/gfw-haproxy/gfw-stats.sock mode 600 level user\n maxconn %d", def(s.Connections, 4096))
	if s.Logging {
		l(" log stdout format raw local0")
	}
	l("defaults\n timeout connect %ds\n timeout client %ds\n timeout server %ds", def(s.Connect, 5), def(s.Client, 60), def(s.Server, 60))
	if s.Retries > 0 {
		l(" retries %d", s.Retries)
	}
	if s.Logging {
		l(" log global")
	}
	for _, p := range c.Pools {
		members := c.members(p.Name)
		if len(members) == 0 {
			continue
		}
		mode := "http"
		for _, f := range c.Frontends {
			if f.Pool == p.Name && f.Mode == "tcp" {
				mode = "tcp"
			}
		}
		l("backend pool_%s\n mode %s\n balance %s", p.Name, mode, p.Algorithm)
		if p.Stick > 0 {
			l(" stick-table type ipv6 size 10k expire %ds\n stick on src", p.Stick)
		}
		check := Check{Interval: 3, Rise: 2, Fall: 2}
		for _, v := range c.Checks {
			if v.Name == p.Check {
				check = v
			}
		}
		if check.Type == "http" {
			l(" option httpchk GET %s\n http-check expect status %d", check.Path, check.Status)
		}
		for _, v := range members {
			opt := ""
			if v.MaxConn > 0 {
				opt = fmt.Sprintf(" maxconn %d", v.MaxConn)
			}
			if v.Backup {
				opt += " backup"
			}
			if p.TLSName != "" {
				opt += fmt.Sprintf(" ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt sni str(%s) verifyhost %s check-sni %s", p.TLSName, p.TLSName, p.TLSName)
			}
			l(" server srv_%s %s weight %d check inter %ds fall %d rise %d%s", v.Name, address(v.Address, v.Port), v.Weight, check.Interval, check.Fall, check.Rise, opt)
		}
	}
	for _, f := range c.Frontends {
		mode := "http"
		if f.Mode == "tcp" {
			mode = "tcp"
		}
		l("frontend site_%s\n mode %s", f.Name, mode)
		opt := ""
		if f.Mode == "https" {
			opt = " ssl crt /var/lib/gfw-haproxy/tls/" + f.Certificate + ".pem ssl-min-ver TLSv1.2"
			if f.HTTP2 {
				opt += " alpn h2,http/1.1"
			}
		}
		l(" bind %s%s", address(f.Address, f.Port), opt)
		if s.Logging {
			l(" log-format \"GFW %%ci %%ft %%ST %%B\"")
		}
		if mode == "http" {
			if f.Host != "" {
				l(" http-request deny unless { hdr(host),lower,field(1,:) -i %s }", f.Host)
			}
			l(" http-request set-header X-Forwarded-For %%[src]\n http-request set-header X-Forwarded-Proto %s", f.Mode)
			for _, a := range c.ACLs {
				used := false
				for _, r := range c.Routes {
					if r.Frontend == f.Name && r.ACL == a.Name {
						used = true
						break
					}
				}
				if !used {
					continue
				}
				expr := map[string]string{"src": "src", "path": "path_beg", "host": "hdr(host),lower,field(1,:) -i", "method": "method"}[a.Type]
				val := a.Value
				if a.Type == "src" {
					val = strings.Join(networkList(val), " ")
				}
				l(" acl rule_%s %s %s", a.Name, expr, val)
			}
			// HAProxy always processes http-request actions before backend selection.
			for _, early := range []bool{true, false} {
				for _, r := range c.Routes {
					if r.Frontend != f.Name || one(r.Action, "deny", "redirect") != early {
						continue
					}
					cond := "if { path_beg " + r.Path + " }"
					if r.ACL != "" {
						cond = "if rule_" + r.ACL
						if r.Invert {
							cond = "unless rule_" + r.ACL
						}
					}
					switch r.Action {
					case "deny":
						l(" http-request deny %s", cond)
					case "redirect":
						l(" http-request redirect scheme https code 301 %s", cond)
					default:
						l(" use_backend pool_%s %s", r.Pool, cond)
					}
				}
			}
		}
		l(" default_backend pool_%s", f.Pool)
	}
}

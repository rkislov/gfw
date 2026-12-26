// Package proxy defines typed configuration for the two native controllers.
// Never interpolate a browser-supplied expression or native directive.
package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Config struct {
	Enabled   bool       `json:"enabled"`
	Settings  Settings   `json:"settings"`
	Pools     []Pool     `json:"pools"`
	Servers   []Server   `json:"servers"`
	Frontends []Frontend `json:"frontends"`
	Routes    []Route    `json:"routes"`
	Checks    []Check    `json:"checks,omitempty"`
	ACLs      []ACL      `json:"acls,omitempty"`
	Headers   []Headers  `json:"headers,omitempty"`
	Limits    []Limit    `json:"limits,omitempty"`
}
type Settings struct {
	CacheMiB    int  `json:"cache_mib,omitempty"`
	Workers     int  `json:"workers,omitempty"`
	Connections int  `json:"connections,omitempty"`
	Connect     int  `json:"connect,omitempty"`
	Client      int  `json:"client,omitempty"`
	Server      int  `json:"server,omitempty"`
	Keepalive   int  `json:"keepalive,omitempty"`
	Body        int  `json:"body,omitempty"`
	Retries     int  `json:"retries,omitempty"`
	Gzip        bool `json:"gzip,omitempty"`
	HideVersion bool `json:"hide_version,omitempty"`
	Logging     bool `json:"logging,omitempty"`
}
type Pool struct {
	Stick     int    `json:"stick,omitempty"`
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Check     string `json:"check,omitempty"`
	Keepalive int    `json:"keepalive,omitempty"`
	TLSName   string `json:"tls_name,omitempty"`
}
type Server struct {
	Name        string `json:"name"`
	Pool        string `json:"pool"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Weight      int    `json:"weight"`
	Backup      bool   `json:"backup"`
	Disabled    bool   `json:"disabled,omitempty"`
	MaxConn     int    `json:"max_conn,omitempty"`
	Failures    int    `json:"failures,omitempty"`
	FailTimeout int    `json:"fail_timeout,omitempty"`
}
type Frontend struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Mode        string `json:"mode"`
	Host        string `json:"host"`
	Certificate string `json:"certificate"`
	Pool        string `json:"pool"`
	Headers     string `json:"headers,omitempty"`
	ACL         string `json:"acl,omitempty"`
	Limit       string `json:"limit,omitempty"`
	HTTP2       bool   `json:"http2,omitempty"`
}
type Route struct {
	Cache     int    `json:"cache,omitempty"`
	Rewrite   string `json:"rewrite,omitempty"`
	Frontend  string `json:"frontend"`
	Path      string `json:"path"`
	Pool      string `json:"pool"`
	ACL       string `json:"acl,omitempty"`
	Invert    bool   `json:"invert,omitempty"`
	Action    string `json:"action,omitempty"`
	Exact     bool   `json:"exact,omitempty"`
	Websocket bool   `json:"websocket,omitempty"`
}
type Check struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Path     string `json:"path,omitempty"`
	Status   int    `json:"status,omitempty"`
	Interval int    `json:"interval"`
	Rise     int    `json:"rise"`
	Fall     int    `json:"fall"`
}
type ACL struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}
type Headers struct {
	Name     string `json:"name"`
	HSTS     int    `json:"hsts,omitempty"`
	Frame    string `json:"frame,omitempty"`
	Nosniff  bool   `json:"nosniff,omitempty"`
	Referrer string `json:"referrer,omitempty"`
}
type Limit struct {
	Name        string `json:"name"`
	Rate        int    `json:"rate"`
	Burst       int    `json:"burst"`
	Connections int    `json:"connections"`
}

var (
	id   = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,47}$")
	dns  = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
	path = regexp.MustCompile("^/[a-zA-Z0-9_./-]{0,160}$")
)

func ValidEngine(e string) bool          { return e == "nginx" || e == "haproxy" }
func address(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }
func validIP(ip string) bool {
	a, e := netip.ParseAddr(ip)
	return e == nil && a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" && a.String() == ip
}
func validHost(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !dns.MatchString(l) {
			return false
		}
	}
	return true
}
func validPath(p string) bool {
	return path.MatchString(p) && !strings.Contains(p, "..") && !strings.Contains(p, "//")
}
func one(s string, choices ...string) bool { return slices.Contains(choices, s) }
func between(n, lo, hi int) bool           { return n >= lo && n <= hi }
func networkList(v string) []string        { return strings.Fields(strings.ReplaceAll(v, ",", " ")) }
func validNets(v string) bool {
	nets := networkList(v)
	if !between(len(nets), 1, 64) || len(v) > 2048 {
		return false
	}
	for _, n := range nets {
		p, e := netip.ParsePrefix(n)
		if e != nil || p != p.Masked() || p.Addr().Is4In6() || p.String() != n {
			return false
		}
	}
	return true
}
func claim(m map[string]bool, k string) bool {
	if !id.MatchString(k) || m[k] {
		return false
	}
	m[k] = true
	return true
}
func (c Config) Validate(engine string) error {
	ng := engine == "nginx"
	if !ValidEngine(engine) || len(c.Pools) > 64 || len(c.Servers) > 256 || len(c.Frontends) > 64 || len(c.Routes) > 256 || len(c.Checks) > 64 || len(c.Headers) > 64 || len(c.Limits) > 32 || len(c.ACLs) > 128 {
		return errors.New("проверьте тип пакета и размер списков")
	}
	if c.Enabled && len(c.Frontends) == 0 {
		return errors.New("добавьте точку входа")
	}
	s := c.Settings
	if !between(s.CacheMiB, 0, 1024) || !ng && s.CacheMiB != 0 || !between(s.Connections, 0, 65535) || !between(s.Connect, 0, 300) || !between(s.Client, 0, 86400) || !between(s.Server, 0, 86400) || !between(s.Keepalive, 0, 3600) || !between(s.Body, 0, 4096) || !between(s.Workers, 0, 32) || !between(s.Retries, 0, 10) {
		return errors.New("проверьте лимиты и тайм-ауты службы")
	}
	if ng && (len(c.Checks) > 0 || s.Retries != 0) || !ng && (len(c.Headers)+len(c.Limits) > 0 || s.Workers+s.Keepalive+s.Body != 0 || s.Gzip || s.HideVersion) {
		return errors.New("настройка относится к другому пакету")
	}
	checks, headers, limits, acls := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, v := range c.Checks {
		if !claim(checks, v.Name) || !between(v.Interval, 1, 3600) || !between(v.Rise, 1, 100) || !between(v.Fall, 1, 100) || !one(v.Type, "tcp", "http") || v.Type == "http" && (!validPath(v.Path) || !between(v.Status, 100, 599)) || v.Type == "tcp" && (v.Path != "" || v.Status != 0) {
			return errors.New("проверьте имя, интервал, путь и код проверки доступности")
		}
	}
	for _, v := range c.Headers {
		if !claim(headers, v.Name) || !between(v.HSTS, 0, 63072000) || !one(v.Frame, "", "DENY", "SAMEORIGIN") || !one(v.Referrer, "", "no-referrer", "same-origin", "strict-origin-when-cross-origin") {
			return errors.New("проверьте профиль заголовков защиты")
		}
	}
	for _, v := range c.Limits {
		if !claim(limits, v.Name) || !between(v.Rate, 1, 10000) || !between(v.Burst, 0, 10000) || !between(v.Connections, 0, 65535) {
			return errors.New("проверьте зону ограничений и частоту запросов")
		}
	}
	for _, v := range c.ACLs {
		ok := ng && one(v.Type, "allow", "deny") && validNets(v.Value) || !ng && (v.Type == "src" && validNets(v.Value) || v.Type == "host" && validHost(v.Value) || v.Type == "path" && validPath(v.Value) || v.Type == "method" && one(v.Value, "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"))
		if !claim(acls, v.Name) || !ok {
			return errors.New("проверьте имя, тип и значение ACL. Для адресов указывайте сети CIDR")
		}
	}
	pools, primary, names := map[string]bool{}, map[string]bool{}, map[string]bool{}
	byName := map[string]Pool{}
	for _, p := range c.Pools {
		if !claim(pools, p.Name) || !one(p.Algorithm, "roundrobin", "leastconn", "source") && (ng || !one(p.Algorithm, "first", "random")) || p.Check != "" && !checks[p.Check] || !between(p.Keepalive, 0, 4096) || !ng && p.Keepalive > 0 || p.TLSName != "" && !validHost(p.TLSName) {
			return errors.New("проверьте имя пула, балансировку, TLS и проверку доступности")
		}
		if !between(p.Stick, 0, 86400) || ng && p.Stick != 0 {
			return errors.New("проверьте время привязки клиента к серверу HAProxy")
		}
		byName[p.Name] = p
	}
	for _, v := range c.Servers {
		if !claim(names, v.Name) || !pools[v.Pool] || !validIP(v.Address) || !between(v.Port, 1, 65535) || !between(v.Weight, 1, 256) || !between(v.MaxConn, 0, 65535) || !between(v.Failures, 0, 100) || !between(v.FailTimeout, 0, 3600) || !ng && (v.Failures+v.FailTimeout != 0) || ng && v.Backup && byName[v.Pool].Algorithm == "source" {
			return errors.New("проверьте имя, пул, IP, порт и параметры сервера. Для IP Hash резерв недоступен")
		}
		if !v.Disabled && !v.Backup {
			primary[v.Pool] = true
		}
	}
	modes, binds, uses := map[string]string{}, map[string]string{}, map[string]string{}
	hosts := map[string]bool{}
	for _, f := range c.Frontends {
		bind := address(f.Address, f.Port)
		key := bind + "/" + strings.ToLower(f.Host)
		if !id.MatchString(f.Name) || modes[f.Name] != "" || !validIP(f.Address) || !between(f.Port, 1, 65535) || f.Port == 22 || f.Port == 8443 || hosts[key] || binds[bind] != "" && (!ng || f.Host == "" || binds[bind] != f.Mode) {
			return errors.New("проверьте уникальность точки входа и локальный IP. Порты 22 и 8443 зарезервированы")
		}
		if !one(f.Mode, "http", "https", "tcp") && !(ng && f.Mode == "udp") {
			return errors.New("неподдерживаемый режим")
		}
		if f.Mode == "https" && !id.MatchString(f.Certificate) || f.Mode != "https" && (f.Certificate != "" || f.HTTP2) {
			return errors.New("для HTTPS укажите имя PEM без расширения. HTTP/2 доступен с TLS")
		}
		mode := "http"
		if one(f.Mode, "tcp", "udp") {
			mode = f.Mode
		}
		if f.Host != "" && (!validHost(f.Host) || mode != "http") || f.ACL != "" && (!ng || !acls[f.ACL]) || f.Headers != "" && !headers[f.Headers] || f.Limit != "" && !limits[f.Limit] || mode != "http" && (f.Headers+f.ACL+f.Limit != "") {
			return errors.New("проверьте домен и ссылки на профили HTTP")
		}
		if !primary[f.Pool] {
			return errors.New("для точки входа нужен пул с активным основным сервером")
		}
		if uses[f.Pool] != "" && uses[f.Pool] != mode || ng && mode != "http" && (byName[f.Pool].TLSName != "" || byName[f.Pool].Keepalive > 0) {
			return errors.New("для потока нужен отдельный пул без настроек HTTP")
		}
		modes[f.Name] = mode
		uses[f.Pool] = mode
		hosts[key] = true
		binds[bind] = f.Mode
		if f.Host == "" {
			binds[bind] = "exclusive"
		}
	}
	seen := map[string]bool{}
	for _, r := range c.Routes {
		if modes[r.Frontend] != "http" || !one(r.Action, "", "proxy", "deny", "redirect") {
			return errors.New("выберите HTTP-сайт и действие")
		}
		if !between(r.Cache, 0, 86400) || r.Cache != 0 && (!ng || r.Websocket || c.Settings.CacheMiB == 0 || !one(r.Action, "", "proxy")) {
			return errors.New("для кеша задайте размер в основных настройках и выберите Location без WebSocket")
		}
		if r.Rewrite != "" && (!ng || !validPath(r.Rewrite) || !one(r.Action, "", "proxy")) {
			return errors.New("для замены префикса нужен путь NGINX, начинающийся с /")
		}
		if r.Action == "" || r.Action == "proxy" {
			if !primary[r.Pool] || one(uses[r.Pool], "tcp", "udp") {
				return errors.New("правилу нужен активный HTTP-пул")
			}
		} else if r.Pool != "" || r.Websocket {
			return errors.New("для отказа или перенаправления пул не нужен")
		}
		if ng {
			key := fmt.Sprintf("%s:%t:%s", r.Frontend, r.Exact, r.Path)
			if !validPath(r.Path) || seen[key] || r.ACL != "" || r.Invert {
				return errors.New("проверьте уникальность и префикс Location")
			}
			seen[key] = true
		} else if r.Websocket || r.Exact || r.ACL != "" && (!acls[r.ACL] || r.Path != "") || r.ACL == "" && (!validPath(r.Path) || r.Invert) {
			return errors.New("выберите условие ACL или укажите префикс пути")
		}
		if r.Action == "redirect" {
			for _, f := range c.Frontends {
				if f.Name == r.Frontend && (f.Mode != "http" || f.Host == "") {
					return errors.New("для перенаправления на HTTPS нужен HTTP-сайт с заданным доменом")
				}
			}
		}
	}
	return nil
}

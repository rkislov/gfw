// Package netdiag supplies bounded, read-only diagnostics for the local gateway.
package netdiag

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Request struct {
	Tool      string `json:"tool"`
	Target    string `json:"target,omitempty"`
	Interface string `json:"interface,omitempty"`
	Family    string `json:"family,omitempty"`
	Record    string `json:"record,omitempty"`
	Count     int    `json:"count,omitempty"`
}
type Interface struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	MTU       int      `json:"mtu"`
	Addresses []string `json:"addresses"`
}
type Neighbor struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	State     string `json:"state"`
}
type Route struct {
	Destination string `json:"destination"`
	Interface   string `json:"interface"`
	Gateway     string `json:"gateway"`
	Table       int    `json:"table"`
	Metric      int    `json:"metric"`
	Protocol    string `json:"protocol"`
	Type        string `json:"type"`
}
type VPN struct {
	Protocol  string `json:"protocol"`
	Name      string `json:"name"`
	Interface string `json:"interface"`
	State     string `json:"state"`
	Sessions  int    `json:"sessions"`
	Peers     int    `json:"peers,omitempty"`
	Handshake string `json:"handshake,omitempty"`
	RX        uint64 `json:"rx_bytes"`
	TX        uint64 `json:"tx_bytes"`
}
type Step struct {
	Seq     int     `json:"seq"`
	Address string  `json:"address"`
	Status  string  `json:"status"`
	MS      float64 `json:"ms"`
}
type Answer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}
type Result struct {
	Time        time.Time   `json:"time"`
	Version     string      `json:"version,omitempty"`
	Request     Request     `json:"request"`
	Interfaces  []Interface `json:"interfaces,omitempty"`
	Neighbors   []Neighbor  `json:"neighbors,omitempty"`
	Routes      []Route     `json:"routes,omitempty"`
	VPN         []VPN       `json:"vpn,omitempty"`
	Warnings    []string    `json:"warnings,omitempty"`
	Destination string      `json:"destination,omitempty"`
	Steps       []Step      `json:"steps,omitempty"`
	Answers     []Answer    `json:"answers,omitempty"`
	DNSCode     string      `json:"dns_code,omitempty"`
	Resolver    string      `json:"resolver,omitempty"`
	MS          float64     `json:"ms,omitempty"`
}

var label = regexp.MustCompile(`^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)
var types = map[string]uint16{"A": dns.TypeA, "AAAA": dns.TypeAAAA, "MX": dns.TypeMX, "NS": dns.TypeNS, "TXT": dns.TypeTXT, "CNAME": dns.TypeCNAME, "PTR": dns.TypePTR}

func validName(s string) bool {
	if len(s) > 254 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func (r Request) Validate() error {
	ip, err := netip.ParseAddr(r.Target)
	switch r.Tool {
	case "interfaces", "neighbors", "routes", "vpn", "report":
		if r != (Request{Tool: r.Tool}) {
			return errors.New("Для просмотра таблиц не нужны параметры")
		}
	case "ping", "traceroute":
		limit := 5
		if r.Tool == "traceroute" {
			limit = 30
		}
		if r.Count < 1 || r.Count > limit || r.Record != "" || len(r.Interface) > 15 || strings.ContainsAny(r.Interface, "/\x00 \r\n") || (r.Family != "" && r.Family != "4" && r.Family != "6") {
			return errors.New("Проверьте параметры диагностики")
		}
		if err != nil && !validName(r.Target) || ip.Zone() != "" {
			return errors.New("Укажите один IP-адрес или имя узла. Интерфейс выбирается отдельно")
		}
	case "dns":
		if r.Interface != "" || r.Count != 0 || r.Family != "" || types[r.Record] == 0 {
			return errors.New("Проверьте тип записи DNS")
		}
		if r.Record == "PTR" {
			if err != nil || ip.Zone() != "" {
				return errors.New("Для PTR укажите IP-адрес")
			}
		} else if !validName(r.Target) {
			return errors.New("Проверьте доменное имя")
		}
	default:
		return errors.New("Неизвестный вид диагностики")
	}
	return nil
}

func Run(ctx context.Context, r Request) (Result, error) {
	out := Result{Time: time.Now().UTC(), Request: r}
	if err := r.Validate(); err != nil {
		return out, err
	}
	switch r.Tool {
	case "dns":
		conf, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil || len(conf.Servers) == 0 {
			return out, errors.New("Нет системного DNS-сервера")
		}
		for _, server := range conf.Servers {
			if ctx.Err() != nil {
				break
			}
			err = lookup(ctx, &out, net.JoinHostPort(server, conf.Port))
			if err == nil {
				return out, nil
			}
		}
		return out, errors.New("Нет ответа от системных DNS-серверов")
	case "ping", "traceroute":
		if r.Interface != "" {
			link, err := net.InterfaceByName(r.Interface)
			if err != nil || link.Flags&net.FlagUp == 0 {
				return out, errors.New("Интерфейс отсутствует или выключен")
			}
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip"+r.Family, r.Target)
		if err == nil {
			for _, ip := range ips {
				ip = ip.Unmap()
				if !ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					continue
				}
				if ip.Is6() && ip.IsLinkLocalUnicast() {
					if r.Interface == "" {
						return out, errors.New("Для локального IPv6 выберите интерфейс")
					}
					ip = ip.WithZone(r.Interface)
				}
				out.Destination = ip.String()
				err = probe(ctx, &out, ip)
				return out, err
			}
		}
		return out, errors.New("Не удалось определить адрес узла для выбранной версии IP")
	case "vpn": // Runtime summaries are added by the agent.
	default:
		if err := tables(&out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func lookup(ctx context.Context, out *Result, server string) error {
	r := out.Request
	name := dns.Fqdn(r.Target)
	if r.Record == "PTR" {
		var err error
		name, err = dns.ReverseAddr(r.Target)
		if err != nil {
			return err
		}
	}
	q := new(dns.Msg).SetQuestion(name, types[r.Record])
	start := time.Now()
	for _, transport := range []string{"udp", "tcp"} {
		c := dns.Client{Net: transport, Timeout: 2 * time.Second}
		m, _, err := c.ExchangeContext(ctx, q, server)
		if err != nil {
			return err
		}
		if m.Truncated {
			continue
		}
		if len(m.Question) != 1 || !strings.EqualFold(m.Question[0].Name, name) || m.Question[0].Qtype != q.Question[0].Qtype {
			return errors.New("Неверный ответ DNS")
		}
		out.Resolver = server
		out.MS = float64(time.Since(start).Microseconds()) / 1000
		out.DNSCode = dns.RcodeToString[m.Rcode]
		for _, rr := range m.Answer {
			h := rr.Header()
			out.Answers = append(out.Answers, Answer{h.Name, dns.TypeToString[h.Rrtype], h.Ttl, strings.TrimSpace(strings.TrimPrefix(rr.String(), h.String()))})
		}
		return nil
	}
	return errors.New("Неполный ответ DNS")
}

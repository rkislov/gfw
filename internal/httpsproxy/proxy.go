// Package httpsproxy implements explicit and transparent inspection for managed clients.
package httpsproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"golang.org/x/net/http2"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
)

type Policy struct {
	Transparent bool     `json:"transparent,omitempty"`
	Engine      string   `json:"engine"`
	Revision    int      `json:"revision"`
	Enabled     bool     `json:"enabled"`
	Listen      string   `json:"listen"`
	CA          string   `json:"ca"`
	Clients     []string `json:"clients"`
	Inspect     []string `json:"inspect"`
	Bypass      []string `json:"bypass"`
	Signatures  string   `json:"signatures"`
	IOC         string   `json:"ioc"`
}
type Event struct {
	Rule     string      `json:"rule,omitempty"`
	RuleID   string      `json:"rule_id,omitempty"`
	Protocol string      `json:"protocol,omitempty"`
	Engine   string      `json:"engine"`
	Time     time.Time   `json:"time"`
	Client   string      `json:"client"`
	Host     string      `json:"host"`
	Result   string      `json:"result"`
	Bytes    int         `json:"bytes"`
	Verdict  ids.Verdict `json:"verdict"`
}
type Scanner func(context.Context, ids.Download) (ids.Verdict, error)
type Issuer func(string, string) (tls.Certificate, error)
type Proxy struct {
	roots    *x509.CertPool
	policy   Policy
	clients  []netip.Prefix
	scan     Scanner
	issue    Issuer
	report   func(Event)
	slots    chan struct{}
	bodies   chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	resolve  func(context.Context, string) (netip.Addr, error)
	lookupIP func(context.Context, string, string) ([]netip.Addr, error)
	dial     func(context.Context, string, string) (net.Conn, error)
}

func New(p Policy, issue Issuer, scan Scanner, report func(Event)) (*Proxy, error) {
	if p.Engine != "" && p.Engine != "cpu" && p.Engine != "ktls" && p.Engine != "qat" {
		return nil, errors.New("недопустимый режим TLS")
	}
	addr, e := netip.ParseAddrPort(p.Listen)
	if (p.Enabled || !p.Transparent) && (e != nil || addr.Port() < 1024 || addr.Addr().Zone() != "" || !addr.Addr().Is4() || !(addr.Addr().IsPrivate() || addr.Addr().IsLoopback())) {
		return nil, errors.New("укажите внутренний IP и порт 1024–65535")
	}
	if len(p.Clients) == 0 || len(p.Clients) > 64 || len(p.Inspect) == 0 || len(p.Inspect)+len(p.Bypass) > 128 {
		return nil, errors.New("нужны 1–64 клиентские сети и до 128 доменов, включая проверяемый домен")
	}
	x := &Proxy{policy: p, scan: scan, issue: issue, report: report, slots: make(chan struct{}, 32), bodies: make(chan struct{}, 4), resolve: resolvePublic, lookupIP: net.DefaultResolver.LookupNetIP, dial: (&net.Dialer{Timeout: 7 * time.Second}).DialContext}
	for _, v := range p.Clients {
		q, err := netip.ParsePrefix(v)
		if err != nil || q != q.Masked() || !q.Addr().Is4() || !internalNetwork(q) {
			return nil, errors.New("допустимы только внутренние клиентские сети в формате CIDR")
		}
		x.clients = append(x.clients, q)
	}
	for _, v := range []string{p.Signatures, p.IOC} {
		if v == "" && !p.Enabled && p.Transparent {
			continue
		}
		if v != "off" && v != "alert" && v != "block" {
			return nil, errors.New("выберите действие проверки")
		}
	}
	for i, h := range append(slices.Clone(p.Inspect), p.Bypass...) {
		if p.Transparent && !p.Enabled {
			if i < len(p.Inspect) && h == "*" {
				continue
			}
			h = strings.TrimPrefix(h, "*.")
		}
		if !inspection.Domain(h) {
			return nil, errors.New("укажите домены в нижнем регистре. Маски доступны только при выключенном явном прокси")
		}
	}
	probe := p.Inspect[0]
	if strings.Contains(probe, "*") {
		probe = "check.example.org"
	}
	if _, err := issue(p.CA, probe); err != nil {
		return nil, err
	}
	x.ctx, x.cancel = context.WithCancel(context.Background())
	return x, nil
}
func internalNetwork(q netip.Prefix) bool {
	for _, s := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		p := netip.MustParsePrefix(s)
		if p.Contains(q.Addr()) && p.Bits() <= q.Bits() {
			return true
		}
	}
	return false
}
func (p *Proxy) Close() { p.cancel() }
func resolvePublic(ctx context.Context, h string) (netip.Addr, error) {
	// Pin the validated address for the whole connection. Use native IPv4 to
	// avoid mapped, NAT64 and transition addresses reaching internal services.
	rr, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
	if e != nil {
		return netip.Addr{}, e
	}
	return publicIPv4(rr)
}
func publicIPv4(rr []netip.Addr) (netip.Addr, error) {
	local, e := net.InterfaceAddrs()
	if e != nil {
		return netip.Addr{}, e
	}
outer:
	for _, a := range rr {
		a = a.Unmap()
		if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"} {
			if netip.MustParsePrefix(s).Contains(a) {
				continue outer
			}
		}
		for _, addr := range local {
			if n, e := netip.ParsePrefix(addr.String()); e == nil && n.Contains(a) {
				continue outer
			}
		}
		return a, nil
	}
	return netip.Addr{}, errors.New("нет внешнего IPv4")
}
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	host, port, e := net.SplitHostPort(r.Host)
	host = strings.ToLower(host)
	bypass := slices.Contains(p.policy.Bypass, host)
	client := remote.Addr().Unmap()
	if err != nil || e != nil || r.Method != "CONNECT" || port != "443" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 || (!bypass && !slices.Contains(p.policy.Inspect, host)) || !slices.ContainsFunc(p.clients, func(n netip.Prefix) bool { return n.Contains(client) }) {
		http.Error(w, "Forbidden", 403)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "Busy", 503)
		return
	}
	ev := Event{Time: time.Now().UTC(), Host: host, Client: client.String(), Result: "error"}
	defer func() {
		if ev.Result != "" {
			p.report(ev)
		}
	}()
	ctx, cancel := context.WithTimeout(p.ctx, 90*time.Second)
	defer cancel()
	ip, err := p.resolve(ctx, host)
	if err != nil {
		http.Error(w, "No public address", 502)
		return
	}
	peer := netip.AddrPortFrom(ip, 443).String()
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(90 * time.Second))
	if rw.Reader.Buffered() != 0 {
		return
	}
	if bypass {
		up, e := p.dial(ctx, "tcp", peer)
		if e != nil {
			return
		}
		defer up.Close()
		if _, e = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return
		}
		ev.Result = "bypass"
		go func() { io.Copy(up, conn); up.Close() }()
		io.Copy(conn, up)
		return
	}
	cert, e := p.issue(p.policy.CA, host)
	if e != nil {
		return
	}
	if _, e = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	p.inspect(ctx, conn, host, ip, client, cert, &ev, p.policy)
}
func (p *Proxy) inspect(ctx context.Context, conn net.Conn, host string, ip, client netip.Addr, cert tls.Certificate, ev *Event, policy Policy) {
	var e error
	down := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hi.ServerName, host) {
			return nil, errors.New("SNI mismatch")
		}
		return &cert, nil
	}})
	if e = down.HandshakeContext(ctx); e != nil {
		return
	}
	defer down.Close()
	if down.ConnectionState().NegotiatedProtocol == "h2" {
		base := *ev
		ev.Result = "" // HTTP/2 reports each stream independently.
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			item := base
			item.Time = time.Now().UTC()
			item.Protocol = "HTTP/2"
			defer func() { p.report(item) }()
			p.exchange(r.Context(), r, host, ip, client, &item, policy, func(code int) { w.WriteHeader(code) }, func(res *http.Response) error {
				for k, v := range res.Header {
					w.Header()[k] = v
				}
				w.WriteHeader(res.StatusCode)
				_, err := io.Copy(w, res.Body)
				return err
			})
		})
		srv := http2.Server{MaxConcurrentStreams: 2, IdleTimeout: 30 * time.Second}
		srv.ServeConn(down, &http2.ServeConnOpts{Context: ctx, Handler: h, BaseConfig: &http.Server{MaxHeaderBytes: 64 << 10}})
		return
	}
	ev.Protocol = "HTTP/1.1"
	fail := func(code int) {
		io.WriteString(down, "HTTP/1.1 "+strconv.Itoa(code)+" "+http.StatusText(code)+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	}
	lr := &io.LimitedReader{R: down, N: 64 << 10}
	req, err := http.ReadRequest(bufio.NewReader(lr))
	if err != nil || lr.N == 0 {
		fail(400)
		return
	}
	lr.N = 8 << 20
	p.exchange(ctx, req, host, ip, client, ev, policy, fail, func(res *http.Response) error { return res.Write(down) })
}

func (p *Proxy) exchange(ctx context.Context, req *http.Request, host string, ip, client netip.Addr, ev *Event, policy Policy, fail func(int), write func(*http.Response) error) {
	if (!strings.EqualFold(req.Host, host) && !strings.EqualFold(req.Host, host+":443")) || req.URL.IsAbs() || !strings.HasPrefix(req.RequestURI, "/") || req.Method == "CONNECT" || req.Header.Get("Upgrade") != "" || req.ContentLength > 8<<20 {
		fail(400)
		return
	}
	peer := netip.AddrPortFrom(ip, 443).String()
	req = req.Clone(ctx)
	req.Body = http.MaxBytesReader(nil, req.Body, 8<<20)
	req.Close = true
	req.RequestURI = ""
	req.URL.Scheme = "https"
	req.URL.Host = host
	req.Host = host
	strip(req.Header)
	req.Header.Set("Accept-Encoding", "identity")
	check := policy.IOC != "off" || policy.Signatures != "off"
	if check {
		req.Header.Set("Accept-Encoding", "gzip, identity")
		req.Header.Del("Range")
		req.Header.Del("If-Range")
	}
	verified, engine, e := p.upstream(ctx, host, peer)
	ev.Engine = engine
	if e != nil {
		fail(502)
		return
	}
	defer verified.Close()
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 20 * time.Second, TLSHandshakeTimeout: 8 * time.Second,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return verified, nil }}
	defer tr.CloseIdleConnections()
	res, e := tr.RoundTrip(req.WithContext(ctx))
	if e != nil {
		fail(502)
		return
	}
	defer res.Body.Close()
	if check && invalidConnection(res.Header) {
		ev.Result = "unsupported"
		fail(502)
		return
	}
	strip(res.Header)
	res.Header.Del("Alt-Svc")
	res.Close = true
	if res.StatusCode == 101 {
		fail(502)
		return
	}
	if check && req.Method != "HEAD" && res.StatusCode != 204 && res.StatusCode != 304 {
		select {
		case p.bodies <- struct{}{}:
			defer func() { <-p.bodies }()
		default:
			ev.Result = "unavailable"
			fail(503)
			return
		}
		b, result := readDownload(res)
		if result != "" {
			ev.Result = result
			fail(502)
			return
		}
		if len(b) > 0 {
			ev.Bytes = len(b)
			v, e := p.scan(ctx, ids.Download{Client: client, Server: ip, Host: host, Data: b, IOC: policy.IOC != "off", Signatures: policy.Signatures != "off"})
			if e != nil {
				ev.Result = "unavailable"
				fail(503)
				return
			}
			ev.Verdict = v
			ev.Result = decide(policy, v)
			if ev.Result == "block" {
				fail(403)
				return
			}
		} else {
			ev.Result = "empty"
		}
		res.Body = io.NopCloser(bytes.NewReader(b))
		res.ContentLength = int64(len(b))
		res.Header.Set("Content-Length", strconv.Itoa(len(b)))
		res.TransferEncoding = nil
		res.Trailer = nil
	} else {
		ev.Result = "proxy"
	}
	if e = write(res); e != nil {
		ev.Result = "error"
	}
}

// Reject ambiguous response framing before removing hop-by-hop fields.
// Decoding and range checks must see the actual representation metadata.
func invalidConnection(h http.Header) bool {
	for _, v := range h.Values("Connection") {
		for _, field := range strings.Split(v, ",") {
			switch strings.ToLower(strings.TrimSpace(field)) {
			case "content-encoding", "content-range", "content-length", "transfer-encoding":
				return true
			}
		}
	}
	return false
}

func strip(h http.Header) {
	for _, s := range h.Values("Connection") {
		for _, k := range strings.Split(s, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Upgrade", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding"} {
		h.Del(k)
	}
}
func decide(p Policy, v ids.Verdict) string {
	if v.IOC && p.IOC == "block" || v.Signature && p.Signatures == "block" {
		return "block"
	}
	if v.IOC || v.Signature {
		return "alert"
	}
	return "clean"
}

// Bound both the compressed stream and the decoded file. Never send a
// prefix before the scanner has returned a verdict on the complete body.
func readDownload(res *http.Response) ([]byte, string) {
	if res.StatusCode == 206 || res.Header.Get("Content-Range") != "" {
		return nil, "unsupported"
	}
	wire := &io.LimitedReader{R: res.Body, N: ids.MaxDownload + (64 << 10) + 1}
	var src io.Reader = wire
	switch strings.ToLower(strings.TrimSpace(strings.Join(res.Header.Values("Content-Encoding"), ","))) {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(wire)
		if err != nil {
			return nil, "unsupported"
		}
		defer z.Close()
		src = z
		for _, h := range []string{"Content-Encoding", "Content-MD5", "ETag", "Digest", "Content-Digest", "Repr-Digest", "Accept-Ranges"} {
			res.Header.Del(h)
		}
	default:
		return nil, "unsupported"
	}
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, src, ids.MaxDownload+1)
	if n > ids.MaxDownload || wire.N == 0 {
		return nil, "limit"
	}
	if err != io.EOF {
		return nil, "unsupported"
	}
	return buf.Bytes(), ""
}

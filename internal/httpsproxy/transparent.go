package httpsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/inspection"
)

type Lookup func(context.Context, inspection.Tuple) (inspection.Target, error)

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

type helloConn struct{ bufferedConn }

// Discard the probe's TLS alert. No bytes may reach the client until the
// decision between pass-through and managed TLS termination has been made.
func (c helloConn) Write(b []byte) (int, error) { return len(b), nil }

func clientHello(ctx context.Context, conn net.Conn) (string, net.Conn) {
	var buf bytes.Buffer
	var host string
	probe := helloConn{bufferedConn{conn, io.TeeReader(io.LimitReader(conn, 64<<10), &buf)}}
	stop := errors.New("hello captured")
	err := tls.Server(probe, &tls.Config{GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		host = strings.ToLower(hi.ServerName)
		return nil, stop
	}}).HandshakeContext(ctx)
	if !errors.Is(err, stop) || !inspection.Domain(host) {
		return "", nil
	}
	return host, bufferedConn{conn, io.MultiReader(bytes.NewReader(buf.Bytes()), conn)}
}

func matches(list []string, host string) bool {
	return slices.ContainsFunc(list, func(v string) bool {
		return v == "*" || v == host || strings.HasPrefix(v, "*.") && strings.HasSuffix(host, v[1:])
	})
}

// AcceptTransparent takes ownership of conn and bounds work before dispatch.
func (p *Proxy) AcceptTransparent(conn net.Conn, lookup Lookup) {
	select {
	case p.slots <- struct{}{}:
		go func() {
			defer func() { <-p.slots }()
			defer conn.Close()
			p.transparent(conn, lookup)
		}()
	default:
		conn.Close()
	}
}
func (p *Proxy) transparent(raw net.Conn, lookup Lookup) {
	client, e := netip.ParseAddrPort(raw.RemoteAddr().String())
	local, err := netip.ParseAddrPort(raw.LocalAddr().String())
	if !p.policy.Transparent || e != nil || err != nil || !client.Addr().IsPrivate() && !client.Addr().IsLoopback() {
		return
	}
	ctx, cancel := context.WithTimeout(p.ctx, 90*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	helloCtx, done := context.WithTimeout(ctx, 7*time.Second)
	defer done()
	target, err := lookup(helloCtx, inspection.Tuple{Client: client, Local: local})
	if err != nil || target.RuleID == "" || !target.Profile.Valid() {
		return
	}
	ev := Event{Rule: target.Rule, RuleID: target.RuleID, Time: time.Now().UTC(), Client: client.Addr().String(), Result: "error"}
	defer func() {
		if ev.Result != "" {
			p.report(ev)
		}
	}()
	if !slices.ContainsFunc(p.clients, func(n netip.Prefix) bool { return n.Contains(client.Addr()) }) {
		ev.Result = "client_denied"
		return
	}
	ip, err := publicIPv4([]netip.Addr{target.Destination})
	if err != nil {
		return
	}
	host, conn := clientHello(helloCtx, raw)
	done()
	ev.Host = host
	if host == "" {
		ev.Result = "no_sni"
		return
	}
	if matches(p.policy.Bypass, host) || matches(target.Profile.Bypass, host) {
		// A client-supplied SNI alone cannot authorize an arbitrary destination.
		rr, err := p.lookupIP(ctx, "ip4", host)
		if err != nil || !slices.ContainsFunc(rr, func(a netip.Addr) bool { return a.Unmap() == ip }) {
			ev.Result = "dns_mismatch"
			return
		}
		up, err := p.dial(ctx, "tcp", netip.AddrPortFrom(ip, 443).String())
		if err != nil {
			return
		}
		defer up.Close()
		ev.Result = "bypass"
		go func() { io.Copy(up, conn); up.Close() }()
		io.Copy(conn, up)
		return
	}
	if !matches(p.policy.Inspect, host) {
		ev.Result = "denied"
		return
	}
	cert, err := p.issue(p.policy.CA, host)
	if err != nil {
		return
	}
	cfg := p.policy
	cfg.Signatures = target.Profile.Signatures
	cfg.IOC = target.Profile.Files
	p.inspect(ctx, conn, host, ip, client.Addr(), cert, &ev, cfg)
}

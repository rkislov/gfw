package httpsproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/pki"
)

func TestManagedHTTPS(t *testing.T) {
	v, e := pki.Open(filepath.Join(t.TempDir(), "pki"))
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	ca, e := v.CreateInspectionCA()
	if e != nil {
		t.Fatal(e)
	}
	pem, e := v.PublicPEM(ca.ID)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("CA")
	}
	upstream, e := v.InspectionCertificate(ca.ID, "download.example.org")
	if e != nil {
		t.Fatal(e)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy header")
		}
		switch r.URL.Path {
		case "/gzip", "/gzip-block":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			if r.URL.Path == "/gzip-block" {
				io.WriteString(z, "/ioc")
			} else {
				io.WriteString(z, r.URL.Path)
			}
			z.Close()
		case "/large":
			io.WriteString(w, strings.Repeat("x", ids.MaxDownload+1))
		case "/partial":
			w.WriteHeader(206)
		default:
			io.WriteString(w, r.URL.Path)
		}
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{upstream}}
	origin.StartTLS()
	defer origin.Close()
	var sensor ids.DownloadScanner
	if os.Getenv("GFW_TEST_DOWNLOAD") != "" {
		dir, e := os.MkdirTemp("/dev/shm", "sensor-")
		if e != nil {
			t.Fatal(e)
		}
		defer os.RemoveAll(dir)
		b, e := ids.NewRuntime("/usr/bin/suricata", dir, t.TempDir(), 65534, 65534)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		sensor = any(b).(ids.DownloadScanner)
	}
	policy := Policy{Listen: "127.0.0.1:3128", CA: ca.ID, Inspect: []string{"download.example.org"}, Clients: []string{"127.0.0.1/32"}, Signatures: "alert", IOC: "block"}
	for _, tc := range []struct {
		path            string
		want            int
		result          string
		bypass, invalid bool
	}{
		{"/ok", 200, "clean", false, false}, {"/gzip", 200, "clean", false, false}, {"/gzip-block", 403, "block", false, false}, {"/ioc", 403, "block", false, false}, {"/sid", 200, "alert", false, false},
		{"/err", 503, "unavailable", false, false}, {"/large", 502, "limit", false, false}, {"/partial", 502, "unsupported", false, false},
		{"/ok", 502, "error", false, true}, {"/ioc", 200, "bypass", true, false},
	} {
		for _, transparent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/transparent=%t", tc.result, transparent), func(t *testing.T) {
				events := make(chan Event, 1)
				cfg := policy
				if transparent {
					cfg.Transparent = true
					cfg.Listen = ""
					cfg.Inspect = []string{"*.example.org"}
					cfg.Signatures, cfg.IOC = "off", "off"
				} else if tc.bypass {
					cfg.Bypass = cfg.Inspect
				}
				p, e := New(cfg, v.InspectionCertificate, func(ctx context.Context, d ids.Download) (ids.Verdict, error) {
					if string(d.Data) == "/err" {
						return ids.Verdict{}, errors.New("scanner")
					}
					if sensor != nil {
						cfg := ids.Config{Enabled: true, Mode: "ips", FailurePolicy: "closed", Interfaces: []string{"eth0"}, HomeNet: []string{"127.0.0.0/8"}, Rules: `alert http any any -> any any (msg:"GFW download test"; file.data; content:"/sid"; sid:1000101; rev:1;)`, FileIOC: &ids.FileIOC{Snapshot: strings.Repeat("a", 64), Lists: map[string]string{"sha256": fmt.Sprintf("%x\n", sha256.Sum256([]byte("/ioc")))}}}
						result, err := sensor.ScanDownload(ctx, cfg, d)
						if err != nil {
							t.Log(err)
						}
						return result, err
					}
					return ids.Verdict{IOC: string(d.Data) == "/ioc", Signature: string(d.Data) == "/sid"}, nil
				}, func(ev Event) { events <- ev })
				if e != nil {
					t.Fatal(e)
				}
				defer p.Close()
				p.resolve = func(context.Context, string) (netip.Addr, error) { return netip.MustParseAddr("203.0.113.1"), nil }
				p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != "203.0.113.1:443" {
						t.Error(addr)
					}
					return net.Dial("tcp", origin.Listener.Addr().String())
				}
				if !tc.invalid {
					p.roots = roots
				}
				srv := httptest.NewServer(p)
				defer srv.Close()
				address, _ := url.Parse(srv.URL)
				h2 := strings.HasPrefix(tc.path, "/gzip")
				tr := &http.Transport{ForceAttemptHTTP2: h2, Proxy: http.ProxyURL(address), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
				if transparent {
					ln, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close()
					profile := inspection.HTTPS{Signatures: "alert", Files: "block"}
					if tc.bypass {
						profile.Bypass = []string{"*.example.org"}
					}
					dst := netip.MustParseAddr("203.0.113.1")
					p.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{dst}, nil }
					go func() {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						p.AcceptTransparent(conn, func(ctx context.Context, tuple inspection.Tuple) (inspection.Target, error) {
							if tuple.Local.String() != ln.Addr().String() {
								t.Error(tuple)
							}
							return inspection.Target{RuleID: "web", Rule: "HTTPS", Profile: profile, Destination: dst}, nil
						})
					}()
					tr.Proxy = nil
					tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
				}
				defer tr.CloseIdleConnections()
				c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
				resp, e := c.Get("https://download.example.org" + tc.path)
				if e != nil {
					t.Fatal(e)
				}
				if h2 && resp.ProtoMajor != 2 {
					t.Fatal(resp.Proto)
				}
				body, e := io.ReadAll(resp.Body)
				resp.Body.Close()
				if e != nil || resp.StatusCode != tc.want || tc.want == 200 && string(body) != tc.path || tc.want != 200 && len(body) > 0 {
					t.Fatal(resp.StatusCode, e, len(body))
				}
				select {
				case ev := <-events:
					if ev.Result != tc.result || transparent && (ev.RuleID != "web" || ev.Rule != "HTTPS") {
						t.Fatal(ev)
					}
				case <-time.After(time.Second):
					t.Fatal("event")
				}
			})
		}
	}
	for _, cfg := range []Policy{{Listen: "0.0.0.0:3128"}, {Listen: "10.0.0.1:3128", Clients: []string{"0.0.0.0/0"}, Inspect: policy.Inspect, IOC: "off", Signatures: "off"}} {
		if _, e := New(cfg, nil, nil, nil); e == nil {
			t.Fatal("public proxy")
		}
	}
}
func TestOpenSSL(t *testing.T) {
	if os.Getenv("GFW_TEST_ACCEL") == "" {
		t.Skip("requires isolated trust store")
	}
	root, e := pki.Open(filepath.Join(t.TempDir(), "pki"))
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	ca, e := root.CreateInspectionCA()
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := root.PublicPEM(ca.ID)
	caPath := filepath.Join(t.TempDir(), "lab.crt")
	if e = os.WriteFile(caPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	orig := helper
	defer func() { helper = orig }()
	helper = strings.Replace(helper, "ssl.create_default_context()", "ssl.create_default_context(cafile='"+caPath+"')", 1)
	cert, e := root.InspectionCertificate(ca.ID, "lab.example.org")
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	up, e := net.Dial("tcp", srv.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	relay, e := openssl(context.Background(), up, "lab.example.org", "openssl")
	if e != nil {
		t.Fatal(e)
	}
	relay.SetDeadline(time.Now().Add(time.Second * 3))
	io.WriteString(relay, "GET / HTTP/1.1\r\nHost: lab.example.org\r\nConnection: close\r\n\r\n")
	body, e := io.ReadAll(relay)
	relay.Close()
	if e != nil || !strings.HasSuffix(string(body), "ok") {
		t.Fatal(string(body), e)
	}
	for _, mode := range []string{"cpu", "ktls", "qat"} {
		p := &Proxy{policy: Policy{Engine: mode}, dial: (&net.Dialer{}).DialContext}
		p.roots = x509.NewCertPool()
		p.roots.AppendCertsFromPEM(raw)
		c, actual, e := p.upstream(context.Background(), "lab.example.org", srv.Listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		t.Log(mode, actual)
		c.SetDeadline(time.Now().Add(time.Second * 3))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: lab.example.org\r\nConnection: close\r\n\r\n")
		b, e := io.ReadAll(c)
		c.Close()
		if e != nil || !strings.HasSuffix(string(b), "ok") {
			t.Fatal(string(b), e)
		}
	}
}

func TestTransparentScope(t *testing.T) {
	if !matches([]string{"*.example.org"}, "www.example.org") || matches([]string{"*.example.org"}, "example.org") || matches([]string{"*.example.org"}, "notexample.org") {
		t.Fatal("wildcard boundary")
	}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "10.2.0.4", "100.64.0.1", "::1"} {
		if _, err := publicIPv4([]netip.Addr{netip.MustParseAddr(ip)}); err == nil {
			t.Fatal(ip)
		}
	}
	for _, tc := range []struct{ host, want string }{
		{"", "no_sni"}, {"outside.example.org", "denied"}, {"login.example.org", "dns_mismatch"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			events := make(chan Event, 1)
			cfg := Policy{Transparent: true, Clients: []string{"127.0.0.1/32"}, Inspect: []string{"download.example.org"}, Bypass: []string{"login.example.org"}}
			p, err := New(cfg, func(string, string) (tls.Certificate, error) { return tls.Certificate{}, nil }, nil, func(e Event) { events <- e })
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			p.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.99")}, nil
			}
			p.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Error("unexpected upstream connection")
				return nil, errors.New("unexpected")
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			p.AcceptTransparent(conn, func(context.Context, inspection.Tuple) (inspection.Target, error) {
				return inspection.Target{RuleID: "web", Destination: netip.MustParseAddr("203.0.113.1"), Profile: inspection.HTTPS{Signatures: "block", Files: "off"}}, nil
			})
			if tc.host == "" {
				tc.host = "203.0.113.1"
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if err = tls.Client(c, &tls.Config{ServerName: tc.host}).Handshake(); err == nil {
				t.Fatal("unexpected success")
			}
			select {
			case ev := <-events:
				if ev.Result != tc.want {
					t.Fatal(ev)
				}
			case <-time.After(time.Second):
				t.Fatal("event")
			}
		})
	}
}

func TestDownloadBounds(t *testing.T) {
	for _, size := range []int{ids.MaxDownload, ids.MaxDownload + 1} {
		var raw bytes.Buffer
		z := gzip.NewWriter(&raw)
		z.Write(make([]byte, size))
		z.Close()
		res := &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(bytes.NewReader(raw.Bytes()))}
		data, result := readDownload(res)
		if size == ids.MaxDownload && (result != "" || len(data) != size) || size > ids.MaxDownload && (data != nil || result != "limit") {
			t.Fatal(size, result, len(data))
		}
		res.Header.Set("Content-Encoding", "gzip")
		res.Body = io.NopCloser(bytes.NewReader(raw.Bytes()[:raw.Len()-1]))
		if d, r := readDownload(res); len(d) != 0 || r == "" {
			t.Fatal("truncated stream")
		}
	}
}

func TestConnectionMetadata(t *testing.T) {
	h := http.Header{"Connection": {"close", "keep-alive"}}
	if invalidConnection(h) {
		t.Fatal("standard connection header")
	}
	for _, k := range []string{"Content-Encoding", "content-range", "content-LENGTH", "Transfer-Encoding"} {
		h["Connection"][1] = "keep-alive, " + k
		if !invalidConnection(h) {
			t.Fatal(k)
		}
	}
}

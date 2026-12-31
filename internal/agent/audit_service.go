package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

// The collector owns the netlink sockets and durable queue across agent
// restarts. Only the privileged agent may reach its control endpoints.
type auditState struct {
	TargetQueues int                `json:"target_queues,omitempty"`
	Audit        traffic.AuditStats `json:"audit"`
	DPI          *l7.Status         `json:"dpi"`
}

func (m *Manager) SetAuditSocket(path string) { m.auditSocket = path }
func (m *Manager) hasTraffic() bool           { return m.traffic != nil || m.auditSocket != "" }
func (m *Manager) auditCall(method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out == nil {
		out = new(bool)
	}
	return agentclient.Call(ctx, m.auditSocket, method, "/control/"+path, in, out)
}
func (m *Manager) auditState() (s auditState) {
	if m.auditSocket != "" {
		if m.auditCall("GET", "state", nil, &s) != nil {
			return auditState{}
		}
	} else {
		if m.traffic != nil {
			s.Audit = m.traffic.PacketAuditStats()
			s.TargetQueues = m.auditTarget
		}
		s.DPI = m.dpi.Status()
	}
	return s
}
func (m *Manager) l7Running() bool {
	s := m.auditState().DPI
	return s != nil && s.Running
}

// One transport and copy-buffer pool per local collector. Clear traffic
// data before retaining a scratch buffer for another request.
type auditProxyBuffers struct{ pool sync.Pool }

func (p *auditProxyBuffers) Get() []byte {
	if v := p.pool.Get(); v != nil {
		return v.([]byte)
	}
	return make([]byte, 64<<10)
}

func (p *auditProxyBuffers) Put(buf []byte) {
	clear(buf)
	p.pool.Put(buf)
}

func registerAuditProxy(mux *http.ServeMux, socket string) {
	buffers := new(auditProxyBuffers)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}, DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	for _, route := range []string{"GET /v1/traffic/status", "GET /v1/traffic/batch", "GET /v1/traffic/segments", "PUT /v1/traffic/queue", "POST /v1/traffic/ack", "POST /v1/traffic/journal-ack"} {
		_, path, _ := strings.Cut(route, " ")
		mux.Handle(route, &httputil.ReverseProxy{Transport: transport, BufferPool: buffers, Rewrite: func(p *httputil.ProxyRequest) {
			u := p.Out.URL
			u.Scheme, u.Host, u.Path, u.RawPath, u.Opaque = "http", "collector", path, "", ""
			p.Out.Host = "collector"
			p.Out.Header.Del("Upgrade")
			p.Out.Header.Del("Connection")
		}})
	}
}
func auditMux(m *Manager) *http.ServeMux {
	mux := http.NewServeMux()
	registerTraffic(mux, m)
	mux.HandleFunc("GET /control/state", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		jsonResponse(w, 200, m.auditState())
	})
	mux.HandleFunc("POST /control/users", func(w http.ResponseWriter, r *http.Request) {
		var users map[string]string
		if jsonRequest(w, r, &users) != nil {
			http.Error(w, "invalid users", 400)
			return
		}
		m.traffic.SetPortalUsers(users)
		jsonResponse(w, 200, true)
	})
	mux.HandleFunc("POST /control/l7", func(w http.ResponseWriter, r *http.Request) {
		var set map[uint64]l7.Binding
		if jsonRequestLimit(w, r, &set, 32<<20) != nil {
			http.Error(w, "invalid bindings", 400)
			return
		}
		for _, b := range set {
			if b.Policy == nil || b.Policy.Validate() != nil {
				http.Error(w, "invalid policy", 400)
				return
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.auditReloading {
			http.Error(w, "reloading", 503)
			return
		}
		if err := m.applyBindings(set); err != nil {
			jsonResponse(w, 503, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, 200, true)
	})
	return mux
}

func RunAuditService(ctx context.Context, dir, socket string) error {
	c, err := traffic.Open(dir)
	if err != nil {
		return err
	}
	return serveAudit(ctx, c, socket, nil, nil)
}
func serveAudit(ctx context.Context, c *traffic.Collector, socket string, reload <-chan os.Signal, replace func(*Manager, func() error) (bool, error)) (err error) {
	consumed := false
	defer func() {
		if !consumed {
			err = errors.Join(err, c.Close())
		}
	}()
	m := &Manager{traffic: c, backend: NFT{Path: "/usr/sbin/nft"}, now: time.Now}
	defer m.StopQueues()
	if err = m.startServiceAudit(); err != nil {
		return err
	}
	if os.Getenv("GFW_VPP_AUDIT") == "1" {
		stop, err := c.ServeVPP("/run/gfw-agent/vpp-audit")
		if err != nil {
			return err
		}
		defer stop()
	}
	if err = os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		return err
	}
	if info, e := os.Lstat(socket); e == nil && info.Mode()&os.ModeSocket != 0 {
		if err = os.Remove(socket); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	srv := &http.Server{Handler: auditMux(m), ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second}
	if path := os.Getenv("NOTIFY_SOCKET"); path != "" {
		conn, e := net.Dial("unixgram", path)
		if e != nil {
			return e
		}
		_, e = conn.Write([]byte("READY=1"))
		conn.Close()
		if e != nil {
			return e
		}
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	for {
		select {
		case <-reload:
			consumed, err = replace(m, func() error { return srv.Shutdown(context.Background()) })
			if consumed {
				return err
			}
		case <-ctx.Done():
			return srv.Shutdown(context.Background())
		case err := <-done:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	}
}

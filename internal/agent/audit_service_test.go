package agent

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestIndependentAuditProxy(t *testing.T) {
	dir, e := os.MkdirTemp("/tmp", "gfw-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "control.sock")
	ln, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	collector := new(traffic.Collector)
	collector.SetAuditReady(true)
	private := auditMux(&Manager{traffic: collector, now: time.Now})
	srv := &http.Server{Handler: private}
	go srv.Serve(ln)
	defer srv.Close()
	m := &Manager{now: time.Now}
	m.SetAuditSocket(socket)
	if err := m.ensureAudit(); err != nil {
		t.Fatal(err)
	}
	if err := m.syncL7(nil, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := m.auditCall("POST", "l7", map[uint64]l7.Binding{2: {ID: "bad"}}, nil); err == nil {
		t.Fatal("missing L7 policy")
	}
	if err := m.auditCall("POST", "users", map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTraffic(mux, m)
	for _, path := range []string{"/control/state", "/v1/traffic/%2e%2e/%2e%2e/control/state", "/v1/traffic/status%2f..%2f..%2fcontrol%2fstate"} {
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
		if res.Code != 404 {
			t.Fatal(path, res.Code)
		}
	}
	m.StopQueues()
	if !m.auditState().Audit.Ready {
		t.Fatal("management shutdown stopped collector")
	}
	srv.Close()
	if m.ensureAudit() == nil {
		t.Fatal("accepted unavailable collector")
	}
}

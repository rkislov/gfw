package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/netdiag"
)

func TestNetworkDiagnosticAPI(t *testing.T) {
	s, h := setup(t)
	const path = "/api/v1/diagnostics/run"
	const vpn = `{"tool":"vpn"}`
	auth := map[string]string{"Authorization": "Bearer " + testToken}
	if request(h, "POST", path, vpn, nil).Code != 401 {
		t.Fatal("missing authentication")
	}
	s.sessions["personal"] = session{User: identity.User{Name: "personal", Role: "user"}, Expires: time.Now().Add(time.Hour), CSRF: "test"}
	if request(h, "POST", path, vpn, map[string]string{"Cookie": "gfw_session=personal", "X-GFW-CSRF": "test"}).Code != 403 {
		t.Fatal("portal access")
	}
	s.sessions["admin"] = session{User: identity.User{Name: "admin", Role: "admin"}, Expires: time.Now().Add(time.Hour), CSRF: "test"}
	if request(h, "POST", path, vpn, map[string]string{"Cookie": "gfw_session=admin"}).Code != 403 {
		t.Fatal("missing csrf")
	}
	if request(h, "POST", path, `{"tool":"ping","target":"localhost","count":999}`, auth).Code != 422 {
		t.Fatal("invalid probe")
	}
	if request(h, "POST", path, vpn, auth).Code != 503 {
		t.Fatal("missing agent")
	}
	dir, err := os.MkdirTemp("/tmp", "netdiag-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "sock")
	l, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: agent.Handler(&agent.Manager{})}
	go srv.Serve(l)
	defer srv.Close()
	check := func(body string) netdiag.Result {
		t.Helper()
		res := request(h, "POST", path, body, auth)
		var out netdiag.Result
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.Version != version {
			t.Fatalf("status %d %s", res.Code, res.Body)
		}
		return out
	}
	if len(check(vpn).Warnings) != 3 {
		t.Fatal("unavailable VPN modules not reported")
	}
	if os.Getenv("GFW_NETDIAG_LAB") == "1" {
		for _, tool := range []string{"ping", "traceroute"} {
			out := check(`{"tool":"` + tool + `","interface":"lo","target":"127.0.0.1","count":1}`)
			if len(out.Steps) != 1 || out.Steps[0].Status != "reply" {
				t.Fatal(out)
			}
		}
		out := check(`{"tool":"report"}`)
		if len(out.Routes) == 0 || len(out.Interfaces) == 0 {
			t.Fatal(out)
		}
		audits, err := s.Store.Audit(t.Context())
		if err != nil || len(audits) != 3 || audits[0].Action != "diagnostics.report" {
			t.Fatal(err, audits)
		}
	}
}

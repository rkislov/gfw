package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/policy"
)

func TestPortalOriginAndStatus(t *testing.T) {
	t.Setenv("GFW_PORTAL_NETWORKS", "192.0.2.0/24, 2001:db8::/64")
	t.Setenv("GFW_PORTAL_URL", "https://gate.test/connect")
	mux := http.NewServeMux()
	s := &Server{}
	s.captiveRoutes(mux, http.NewServeMux())
	req := httptest.NewRequest("GET", "https://gate.test/capport", nil)
	req.RemoteAddr = "192.0.2.55:8888"
	check := func(code int, text string) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != code || !strings.Contains(w.Body.String(), text) {
			t.Fatalf("%d: %s", w.Code, w.Body.String())
		}
	}
	check(200, "\"captive\":true")
	s.clients = map[string]portalLease{"192.0.2.55": {User: "alice", Refreshed: time.Now(), Until: time.Now().Add(time.Minute)}}
	check(200, "\"captive\":false")
	req.Host = "attacker.invalid"
	check(404, "")
	req.Host = "gate.test"
	req.URL.Path = "/connect"
	check(200, "connect.js")
	req.Header.Set("X-Forwarded-For", "192.0.2.55")
	check(404, "")
	req.Header.Del("X-Forwarded-For")
	req.RemoteAddr = "198.51.100.55:8888"
	check(404, "")
	req.RemoteAddr = "[2001:db8::1]:8888"
	check(200, "connect.js")
	req.TLS = nil
	check(404, "")
}

func TestPortalDependencies(t *testing.T) {
	u := identity.User{Name: "alice", Source: "ldap", Role: "user", Grants: []string{"group:dev"}}
	if err := u.Validate(); err != nil {
		t.Fatal(err)
	}
	u.Grants = []string{"group:*"}
	if u.Validate() == nil {
		t.Fatal("wildcard accepted")
	}
	p := policy.Config{Rules: []policy.Rule{{Enabled: true, AccessGroup: "dev", L7: &l7.Policy{Groups: []l7.Group{{QoS: 42}}}}}}
	n := netconfig.Config{}
	t.Setenv("GFW_PORTAL_NETWORKS", "0.0.0.0/0")
	if checks := dependencyChecks(p, n); len(checks) != 2 || checks[0].State == "ok" || checks[1].State == "ok" {
		t.Fatal(checks)
	}
	t.Setenv("GFW_PORTAL_NETWORKS", "192.0.2.0/24")
	n.QoS = &netconfig.QoSConfig{Interfaces: []netconfig.QoSInterface{{Classes: []netconfig.QoSClass{{L7Tag: 42}}}}}
	if checks := dependencyChecks(p, n); len(checks) != 2 || checks[0].State != "ok" || checks[1].State != "ok" {
		t.Fatal(checks)
	}
}

func TestOnlyStandbyMaySync(t *testing.T) {
	yes, no := true, false
	a := haHealth{VIP: "192.0.2.1", VRID: 3, Master: &no, Revision: 10, Digest: "a"}
	b := a
	b.Master = &yes
	b.Digest = "b"
	if !canSyncHA(a, b) || canSyncHA(b, a) {
		t.Fatal("roles")
	}
	for _, edit := range []func(*haHealth){
		func(x *haHealth) { x.VRID++ }, func(x *haHealth) { x.Master = nil }, func(x *haHealth) { x.Master = &no }, func(x *haHealth) { x.Digest = "" }, func(x *haHealth) { x.Digest = "a" }, func(x *haHealth) { x.Revision = 0 }, func(x *haHealth) { x.VIP = "192.0.2.2" },
	} {
		other := b
		edit(&other)
		if canSyncHA(a, other) {
			t.Fatal(other)
		}
	}
}

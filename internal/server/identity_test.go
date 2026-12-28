package server

import (
	"encoding/json"
	"testing"
)

func TestPersonalSessionCannotAdministerOrExportOtherProfiles(t *testing.T) {
	s, h := setup(t)
	if err := s.EnableIdentity(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer s.CloseIdentity()
	admin := map[string]string{"Authorization": "Bearer " + testToken}
	const body = `{"name":"alice","source":"local","role":"user","grants":["openvpn:alice"],"password":"alice test password"}`
	if w := request(h, "PUT", "/api/v1/users", body, admin); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	login := request(h, "POST", "/api/v1/auth/login", `{"username":"alice","password":"alice test password"}`, nil)
	if login.Code != 200 {
		t.Fatal(login.Body.String())
	}
	var auth map[string]string
	if err := json.Unmarshal(login.Body.Bytes(), &auth); err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Cookie": login.Result().Cookies()[0].String(), "X-GFW-CSRF": auth["csrf"]}
	for _, path := range []string{"/users", "/sysctl", "/config", "/wireguard/state"} {
		if w := request(h, "GET", "/api/v1"+path, "", hdr); w.Code != 403 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := request(h, "GET", "/api/v1/portal", "", hdr); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := request(h, "POST", "/api/v1/portal/export", `{"id":"openvpn:bob"}`, hdr); w.Code != 404 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "PUT", "/api/v1/users", `{"name":"alice","source":"local","role":"user","revision":1,"disabled":true}`, admin); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := request(h, "GET", "/api/v1/portal", "", hdr); w.Code != 401 {
		t.Fatalf("disabled user's session remained valid: %d", w.Code)
	}
}

func TestOperatorRoleAndRevoke(t *testing.T) {
	s, h := setup(t)
	dir := t.TempDir()
	if err := s.EnableIdentity(dir); err != nil {
		t.Fatal(err)
	}
	defer s.CloseIdentity()
	admin := map[string]string{"Authorization": "Bearer " + testToken}
	if w := request(h, "PUT", "/api/v1/users", `{"name":"alice","source":"local","role":"user","password":"alice test password"}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	login := request(h, "POST", "/api/v1/auth/login", `{"username":"alice","password":"alice test password"}`, nil)
	var auth map[string]string
	if err := json.Unmarshal(login.Body.Bytes(), &auth); err != nil {
		t.Fatal(err)
	}
	cookie := login.Result().Cookies()[0]
	user := map[string]string{"Cookie": cookie.String(), "X-GFW-CSRF": auth["csrf"]}
	roles := "/api/v1/access/roles"
	if w := request(h, "PUT", roles, `{"name":"Отчёты","rights":["journal"],"members":["alice"]}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	for _, path := range []string{"/access/roles", "/access/sessions", "/users", "/traffic/events", "/config"} {
		if w := request(h, "GET", "/api/v1"+path, "", user); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	if w := request(h, "GET", "/api/v1/audit", "", user); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := request(h, "PUT", roles, `{"name":"Отчёты","rights":["journal"],"members":["admin"],"revision":1}`, admin); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := request(h, "DELETE", roles, `{"name":"Отчёты","revision":1}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := request(h, "GET", "/api/v1/audit", "", user); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request(h, "PUT", roles, `{"name":"Аналитики","rights":["security","readiness"],"members":["alice"]}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	// A readiness report never implies access to the underlying administration APIs.
	for _, op := range []struct{ method, path string }{
		{"GET", "/plugins"}, {"PUT", "/plugins/source"}, {"POST", "/plugins/refresh"},
		{"GET", "/pki/https"}, {"POST", "/pki/https/ca"}, {"GET", "/updates/state"},
		{"GET", "/updates/plugins"}, {"POST", "/access/sessions/revoke"},
	} {
		if w := request(h, op.method, "/api/v1"+op.path, "{}", user); w.Code != 403 {
			t.Fatal(op, w.Code)
		}
	}
	for _, path := range []string{"/security/events", "/readiness", "/xdp/state"} {
		w := request(h, "GET", "/api/v1"+path, "", user)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code, w.Header())
		}
		if path == "/xdp/state" {
			var data map[string]any
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data) != 2 || data["runtime"] == nil || data["error"] == nil {
				t.Fatal("unredacted XDP state")
			}
		}
	}
	for _, path := range []string{"/pki/https", "/access/sessions", "/config", "/ha/pair", "/plugins", "/backups/state"} {
		if w := request(h, "GET", "/api/v1"+path, "", user); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	for _, path := range []string{"/security/events", "/readiness", "/pki/https", "/plugins", "/access/roles"} {
		if w := request(h, "PUT", "/api/v1"+path, "{}", user); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	for _, path := range []string{"/policy/diagnose", "/ha/preview", "/backups/restore", "/traffic/geoip", "/updates/apply"} {
		if w := request(h, "POST", "/api/v1"+path, "{}", user); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	list := request(h, "GET", "/api/v1/access/sessions", "", admin)
	var rows []struct{ Ref string }
	if json.Unmarshal(list.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].Ref == cookie.Value || rows[0].Ref == auth["csrf"] {
		t.Fatal("session listing")
	}
	if w := request(h, "POST", "/api/v1/access/sessions/revoke", `{"ref":"`+rows[0].Ref+`"}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := request(h, "GET", "/api/v1/auth/me", "", user); w.Code != 401 {
		t.Fatal(w.Code)
	}
}

func TestReadiness(t *testing.T) {
	s, h := setup(t)
	s.dataDir = t.TempDir()
	w := request(h, "GET", "/api/v1/readiness", "", map[string]string{"Authorization": "Bearer " + testToken})
	var v struct{ Checks []struct{ ID, State string } }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Checks) < 6 {
		t.Fatal(w.Code, w.Body)
	}
	for _, c := range v.Checks {
		if c.ID == "db" && c.State != "ok" || c.ID == "archives" && c.State != "error" {
			t.Fatal(c)
		}
	}
}

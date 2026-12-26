package server

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/rkislov/gfw/internal/plugins"
	"os"
	"testing"
	"time"
)

func TestPluginLifecycle(t *testing.T) {
	t.Setenv("GFW_PLUGIN_MIRROR", "")
	t.Setenv("GFW_PLUGIN_PUBLIC_KEY", "")
	_, h := setup(t)
	admin := map[string]string{"Authorization": "Bearer " + testToken}
	const route = "/api/v1/plugins"
	list := func() struct {
		Available, Installed []pluginRow
		Error                string
	} {
		w := request(h, "GET", route, "", admin)
		var data struct {
			Available, Installed []pluginRow
			Error                string
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return data
	}
	data := list()
	if len(data.Available) < 2 {
		t.Fatal(data)
	}
	m := data.Available[0]
	body := `{"id":"` + m.ID + `","digest":"` + m.Digest + `"}`
	if w := request(h, "PUT", route, body, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := request(h, "PUT", route, body, admin); w.Code != 409 {
		t.Fatal("stale install")
	}
	t.Setenv("GFW_PLUGIN_MIRROR", "/nonexistent")
	data = list()
	if len(data.Installed) != 1 || data.Error == "" || len(data.Available) != 0 {
		t.Fatal(data)
	}
	if w := request(h, "DELETE", route, `{"id":"`+m.ID+`","previous":"`+m.Digest+`"}`, admin); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if len(list().Installed) != 0 {
		t.Fatal("not removed")
	}
}

func TestMirrorSelection(t *testing.T) {
	_, h := setup(t)
	admin := map[string]string{"Authorization": "Bearer " + testToken}
	const route = "/api/v1/plugins/source"
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"mode":"builtin","minutes":30}`, 200},
		{`{"mode":"custom","minutes":20,"url":"file:///tmp/other"}`, 422},
		{`{"mode":"official","minutes":0}`, 422},
	} {
		if w := request(h, "PUT", route, tc.body, admin); w.Code != tc.status {
			t.Fatal(w.Code, w.Body)
		}
	}
	w := request(h, "POST", "/api/v1/plugins/refresh", "{}", admin)
	var data struct {
		Source struct {
			Mode    string
			Minutes int
		}
	}
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Source.Mode != "builtin" || data.Source.Minutes != 30 {
		t.Fatal(w.Body)
	}
}

func TestMirrorExpiryAndLastGood(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	cfg, _ := plugins.Load(t.Context(), "", "")
	now := time.Now()
	cfg.Expires = now.Add(8 * 24 * time.Hour)
	signed, e := plugins.Sign(cfg, key)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	pin, _ := x509.MarshalPKIXPublicKey(pub)
	source, file := dir+"/index.json", dir+"/trust.pub"
	if os.WriteFile(source, signed, 0600) != nil || os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pin}), 0600) != nil {
		t.Fatal("write")
	}
	t.Setenv("GFW_PLUGIN_MIRROR", source)
	t.Setenv("GFW_PLUGIN_PUBLIC_KEY", file)
	s, _ := setup(t)
	check := func() {
		t.Helper()
		if e := s.refreshMirror(t.Context(), false); e != nil {
			t.Fatal(e)
		}
	}
	check()
	m := &s.mirror
	m.Lock()
	duringRefresh := m.health(now)
	m.Unlock()
	if duringRefresh.State != "ok" {
		t.Fatal("lost health during refresh")
	}
	if m.health(now).State != "ok" || m.health(now.Add(2*24*time.Hour)).State != "error" {
		t.Fatal("expiry warning")
	}
	if err := os.WriteFile(source, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	m.checked = now.Add(-3 * time.Hour)
	check()
	if m.problem == "" || len(m.catalog.Plugins) == 0 || m.health(now).State != "error" {
		t.Fatal("lost cached catalog")
	}
	m.catalog.Expires = now.Add(-time.Hour)
	check()
	if len(m.catalog.Plugins) > 0 {
		t.Fatal("expired catalog")
	}
}

func TestPluginDependencyApproval(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	cfg, _ := plugins.Load(t.Context(), "", "")
	a, b := &cfg.Plugins[0], &cfg.Plugins[1]
	a.Requires = map[string]int{b.ID: b.Version}
	now := time.Now()
	cfg.Expires = now.Add(8 * 24 * time.Hour)
	signed, e := plugins.Sign(cfg, key)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	pin, _ := x509.MarshalPKIXPublicKey(pub)
	source, file := dir+"/index.json", dir+"/trust.pub"
	if os.WriteFile(source, signed, 0600) != nil || os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pin}), 0600) != nil {
		t.Fatal("write")
	}
	t.Setenv("GFW_PLUGIN_MIRROR", source)
	t.Setenv("GFW_PLUGIN_PUBLIC_KEY", file)
	s, h := setup(t)
	admin := map[string]string{"Authorization": "Bearer " + testToken}
	check := func(method string, m *plugins.Manifest, digest string, status, count int) {
		t.Helper()
		change := map[string]any{"id": m.ID, "digest": m.Digest()}
		if method == "DELETE" {
			change["previous"] = m.Digest()
		}
		if digest != "" {
			change["dependencies"] = map[string]any{b.ID: map[string]string{"digest": digest}}
		}
		raw, _ := json.Marshal(change)
		w := request(h, method, "/api/v1/plugins", string(raw), admin)
		if w.Code != status {
			t.Fatal(w.Code, w.Body)
		}
		list, err := s.Store.Installed(t.Context())
		if err != nil || len(list) != count {
			t.Fatal(len(list), err)
		}
	}
	check("PUT", a, "", 409, 0)
	check("PUT", a, "bad", 409, 0)
	check("PUT", a, b.Digest(), 200, 2)
	check("DELETE", b, "", 409, 2)
	check("DELETE", a, "", 200, 1)
	check("DELETE", b, "", 200, 0)
}

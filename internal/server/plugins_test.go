package server

import (
	"encoding/json"
	"testing"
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

package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestUPSPlugin(t *testing.T) {
	s, h := setup(t)
	const path = "/api/v1/plugins/nut"
	for _, op := range []string{"GET", "PUT"} {
		if request(h, op, path, "", nil).Code != 401 {
			t.Fatal("missing authentication")
		}
	}
	settings := http.HandlerFunc(s.upsSettings)
	if w := request(settings, "GET", path, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatal(w.Body)
	}
	cfg := `{"address":"10.2.0.15","name":"rack_1"}`
	if w := request(settings, "PUT", path, cfg, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	for _, bad := range []string{`{"address":"127.0.0.1","name":"-l"}`, `{"address":"192.168.0.1","name":"rack","command":"off"}`} {
		if w := request(settings, "PUT", path, bad, nil); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	if w := request(settings, "GET", path, "", nil); strings.TrimSpace(w.Body.String()) != cfg {
		t.Fatal(w.Body)
	}
	w := request(h, "GET", "/assets/mark.svg", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<svg") || !strings.Contains(request(h, "GET", "/", "", nil).Body.String(), `rel="icon" href="/assets/mark.svg"`) {
		t.Fatal("favicon")
	}
}

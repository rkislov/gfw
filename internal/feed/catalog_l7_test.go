package feed

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCatalogCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feeds/v1/networks/index.json":
			if r.Header.Values("X-Api-Key") != nil || r.URL.RawQuery != "" {
				t.Error("unexpected credentials")
			}
			io.WriteString(w, `{"lists":[{"id":"local","name":"Локальные сети"}]}`)
		case "/feeds/v1/ndpi/profiles.json":
			if r.Header.Get("X-Api-Key") != "fixture" {
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, `{"profiles":[{"id":"media","name":"Медиа","apps":["YouTube"],"categories":["Media"],"action":"drop"}]}`)
		default:
			t.Error("wrong endpoint")
		}
	}))
	defer server.Close()
	c := newClient(server.URL, nil)
	if lists, e := c.Networks(t.Context()); e != nil || len(lists) != 1 || lists[0].ID != "local" {
		t.Fatal(e, lists)
	}
	for _, key := range []string{"", "expired"} {
		if _, e := c.Profiles(t.Context(), key); e == nil {
			t.Error("missing access check")
		}
	}
	if profiles, e := c.Profiles(t.Context(), "fixture"); e != nil || len(profiles) != 1 || profiles[0].Apps[0] != "YouTube" {
		t.Fatal(e, profiles)
	}
}

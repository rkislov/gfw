package promexport

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "gfw.prom")
	handler := Handler(file)
	check := func(method, path string, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != code {
			t.Fatalf("%s %s: %d", method, path, w.Code)
		}
		if code == 200 && w.Body.String() != "gfw_monitor_up 1\n" {
			t.Fatal(w.Body.String())
		}
	}
	check("GET", "/metrics", 503)
	if e := Write(file, []byte("gfw_monitor_up 1\n")); e != nil {
		t.Fatal(e)
	}
	check("GET", "/metrics", 200)
	check("POST", "/metrics", 405)
	check("GET", "/api/v1/config", 404)
	old := time.Now().Add(-30 * time.Second)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	check("GET", "/metrics", 503)
}

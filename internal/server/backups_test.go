package server

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/identity"
)

func TestControlPermissionsAndProxy(t *testing.T) {
	for _, name := range []string{"backups", "updates"} {
		t.Run(name, func(t *testing.T) {
			action := "/create"
			if name == "updates" {
				action = "/check"
			}
			s, h := setup(t)
			dir, err := os.MkdirTemp("/tmp", "gfw-backup-socket-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "control.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			remote := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != action || r.Header.Get("X-GFW-Actor") != "admin" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("wrong proxy request")
				}
				w.Write([]byte("{}"))
			})}
			go remote.Serve(ln)
			defer remote.Close()
			if name == "updates" {
				s.EnableUpdates(sock)
			} else {
				s.EnableBackups(sock)
			}
			s.sessions["user"] = session{User: identity.User{Name: "user", Role: "user"}, CSRF: "csrf", Expires: time.Now().Add(time.Hour)}
			s.sessions["admin"] = session{User: identity.User{Name: "admin", Role: "admin"}, CSRF: "csrf", Expires: time.Now().Add(time.Hour)}
			for _, test := range []struct {
				cookie, csrf string
				code         int
			}{{"", "", 401}, {"user", "csrf", 403}, {"admin", "", 403}, {"admin", "csrf", 200}} {
				w := request(h, "POST", "/api/v1/"+name+action, "{}", map[string]string{"Cookie": "gfw_session=" + test.cookie, "X-GFW-CSRF": test.csrf, "X-GFW-Actor": "wrong"})
				if w.Code != test.code {
					t.Fatal(w.Code, w.Body.String())
				}
			}
			if calls.Load() != 1 {
				t.Fatal("unexpected proxy calls")
			}
		})
	}
}

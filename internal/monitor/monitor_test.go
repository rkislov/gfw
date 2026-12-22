package monitor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/siem"
)

func openTest(t *testing.T, dir string) *Monitor {
	t.Helper()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func TestRecoveryBudgetAndPersistentNotifications(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	m := openTest(t, dir)
	c := m.View().Settings
	c.AutoIDS = true
	c.SIEM = true
	if err := m.Save(c, false, false); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.Save(c, false, false), ErrConflict) {
		t.Fatal("stale config accepted")
	}
	start := time.Now()
	observe := func(delta time.Duration, healthy bool, want int) {
		t.Helper()
		v := Probe("ids", "IDS", true, healthy, "sensor")
		v.Restart = true
		a, err := m.Observe(start.Add(delta), []Check{v}, 5)
		if err != nil || len(a) != want {
			t.Fatalf("%v: %v %v", delta, a, err)
		}
	}
	observe(0, false, 0)
	observe(time.Second*30, false, 1)
	observe(time.Minute, false, 0)
	observe(time.Minute*3, false, 1)
	observe(time.Minute*5, false, 1)
	m = openTest(t, dir)
	observe(time.Minute*7, false, 0)
	if v := m.View(); v.Queued != 1 || len(v.Events) != 1 || v.Events[0].Kind != "incident" {
		t.Fatal(v)
	}
	observe(time.Minute*16, false, 1)
	observe(time.Minute*17, true, 0)
	observe(time.Minute*18, true, 0)
	if v := m.View(); v.Queued != 2 || len(v.Events) != 2 || v.Events[0].Kind != "recovered" {
		t.Fatal(v)
	}
	now := start.Add(19 * time.Minute)
	for i := range 5 {
		j, _, ok := m.Next("siem", now)
		if !ok || j.SIEMRevision != 5 || j.Tries != i || j.Event.Kind != "incident" {
			t.Fatal(j)
		}
		if err := m.Finish(j, now, false, false); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := m.Next("siem", now.Add(59*time.Second)); i < 4 && ok {
			t.Fatal("no backoff")
		}
		now = now.Add(time.Minute << i)
		m = openTest(t, dir)
	}
	if v := m.View(); v.Dropped != 1 || v.Queued != 1 {
		t.Fatal(v)
	}
	j, _, ok := m.Next("siem", now)
	if !ok || j.Event.Kind != "recovered" || m.Finish(j, now, true, false) != nil || m.View().Queued != 0 {
		t.Fatal(j)
	}
}
func TestSecretsAndCounterChanges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	m := openTest(t, dir)
	c := m.View().Settings
	c.Telegram = true
	c.Chat = "-1234"
	c.Token = "12345:abcdefghijklmnopqrstuvwxyz"
	c.Email = true
	c.SMTP = "localhost:587"
	c.From = "a@example.org"
	c.To = "b@example.org"
	c.User = "test"
	c.Password = "smtp-fixture-pass"
	if err := m.Save(c, false, false); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(filepath.Join(dir, "monitor"))
	if err != nil {
		t.Fatal(err)
	}
	m = openTest(t, dir)
	raw, _ := json.Marshal(m.View())
	for _, secret := range []string{c.Password, c.Token} {
		if bytes.Contains(raw, []byte(secret)) || bytes.Contains(disk, []byte(secret)) {
			t.Fatal("secret disclosed")
		}
	}
	for i, n := range []uint64{100, 101, 103, 0, 0} {
		if _, err := m.Observe(time.Now().Add(time.Duration(i)*time.Minute), []Check{Loss("nic", "eth0", n)}, 1); err != nil {
			t.Fatal(err)
		}
	}
	if v := m.View(); len(v.Events) != 2 || v.Queued != 4 || !v.HasToken || !v.HasPassword {
		t.Fatal("wrong state")
	}
	next := m.View().Settings
	next.SMTP = "another.example:587"
	if m.Save(next, false, false) == nil {
		t.Fatal("reused password on new host")
	}
	next = m.View().Settings
	next.Chat = "-5678"
	if err := m.Save(next, false, false); err != nil || m.View().Queued != 2 {
		t.Fatal("wrong recipient", err)
	}
	next = m.View().Settings
	next.Telegram = false
	next.Email = false
	if err := m.Save(next, true, true); err != nil || m.View().Queued != 0 || m.View().HasToken || m.View().HasPassword {
		t.Fatal(err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestTelegramResponse(t *testing.T) {
	c := Config{Token: "123:fixture", Chat: "-123"}
	for _, ok := range []bool{false, true} {
		client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			var msg map[string]string
			if r.Method != "POST" || r.URL.Host != "api.telegram.org" || r.URL.Path != "/bot123:fixture/sendMessage" || json.NewDecoder(r.Body).Decode(&msg) != nil || msg["chat_id"] != c.Chat || msg["text"] != "Проверка" {
				t.Fatal("request")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf("{\"ok\":%t}", ok)))}, nil
		})}
		if err := telegram(t.Context(), client, c, "Проверка"); (err == nil) != ok {
			t.Fatal(err)
		}
	}
}
func TestCEF(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := Event{ID: 5, At: time.Now(), Kind: "incident", Name: "NFLOG", Detail: "Потери"}
	if err = Send(t.Context(), Config{SIEM: true}, "siem", e, siem.Destination{Address: l.Addr().String(), Transport: "tcp"}, "test"); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b, err := io.ReadAll(conn)
	if err != nil || !bytes.Contains(b, []byte("gfw.monitor.incident")) || !bytes.Contains(b, []byte("NFLOG")) {
		t.Fatal(err, string(b))
	}
}

func TestSMTP(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	for _, mode := range []string{"tls", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan bool, 1)
			go func() {
				sent := false
				defer func() { done <- sent }()
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				secure := mode == "tls"
				if secure {
					c = tls.Server(c, fixture.TLS)
				}
				rd := bufio.NewReader(c)
				fmt.Fprint(c, "220 localhost ESMTP\r\n")
				for {
					line, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						if secure {
							fmt.Fprint(c, "250-localhost\r\n250 AUTH PLAIN\r\n")
						} else {
							fmt.Fprint(c, "250-localhost\r\n250 STARTTLS\r\n")
						}
					case strings.HasPrefix(line, "STARTTLS"):
						fmt.Fprint(c, "220 ready\r\n")
						c = tls.Server(c, fixture.TLS)
						rd = bufio.NewReader(c)
						secure = true
					case strings.HasPrefix(line, "AUTH PLAIN") && secure:
						fmt.Fprint(c, "235 ok\r\n")
					case strings.HasPrefix(line, "DATA") && secure:
						fmt.Fprint(c, "354 send\r\n")
						for {
							line, err = rd.ReadString('\n')
							if err != nil {
								return
							}
							if line == ".\r\n" {
								break
							}
							if strings.HasPrefix(line, "Subject:") {
								sent = true
							}
						}
						fmt.Fprint(c, "250 ok\r\n")
					case strings.HasPrefix(line, "QUIT"):
						fmt.Fprint(c, "221 bye\r\n")
						return
					default:
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c := Config{SMTP: l.Addr().String(), SMTPMode: mode, User: "user", Password: "fixture", From: "a@example.org", To: "b@example.org"}
			if err := sendMail(ctx, c, "Проверка", "GFW", &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}); err != nil {
				t.Fatal(err)
			}
			if !<-done {
				t.Fatal("message missing")
			}
		})
	}
}

func TestWANShortOutageAndReplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	m := openTest(t, dir)
	c := m.View().Settings
	c.SIEM = true
	if err := m.Save(c, false, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	batch := []Event{{ID: 1, At: now, Kind: "incident", Name: "WAN A"}, {ID: 2, At: now.Add(time.Second), Kind: "recovered", Name: "WAN A"}}
	for range 2 {
		if err := m.WANTransitions(batch, 5); err != nil {
			t.Fatal(err)
		}
		m = openTest(t, dir)
		if v := m.View(); v.Queued != 2 || len(v.Events) != 2 || v.Events[0].Kind != "recovered" {
			t.Fatal(v)
		}
	}
}

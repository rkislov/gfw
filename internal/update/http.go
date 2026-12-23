package update

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"time"
)

type request struct {
	Channel  string `json:"channel"`
	Version  string `json:"version"`
	SHA      string `json:"sha256"`
	Password string `json:"password"`
	ID       string `json:"id"`
	Seconds  int    `json:"seconds"`
}

func (m *manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	actor := r.Header.Get("X-GFW-Actor")
	if actor == "" || len(actor) > 256 {
		fail(403, "Нужен администратор")
		return
	}
	if !m.TryLock() {
		fail(409, "Центр обновлений занят")
		return
	}
	defer m.Unlock()
	if r.Method == "GET" && r.URL.Path == "/plugins" {
		info, err := m.serviceInfo()
		if err != nil {
			fail(503, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(info)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/state" {
		_ = json.NewEncoder(w).Encode(m.view)
		return
	}
	if r.Method != "POST" {
		fail(404, "Неизвестная операция")
		return
	}
	var in request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		fail(400, "Проверьте параметры")
		return
	}
	if m.pluginTask.Running {
		fail(409, "Выполняется операция с плагином")
		return
	}
	var e error
	switch r.URL.Path {
	case "/plugins/install", "/plugins/remove":
		if err := m.startServiceTask(in.ID, r.URL.Path == "/plugins/remove", actor); err != nil {
			fail(409, err.Error())
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(m.pluginTask)
		return
	case "/check":
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		e = m.check(ctx, in.Channel)
	case "/install":
		e = m.begin(in, actor)
	case "/confirm", "/rollback":
		if r.URL.Path == "/confirm" && m.Pending != nil && r.Header.Get("X-GFW-Version") != m.Pending.Next.Version {
			fail(409, "Новая версия панели ещё не запущена")
			return
		}
		e = m.decide(in.ID, actor, r.URL.Path == "/confirm")
	default:
		fail(404, "Неизвестная операция")
		return
	}
	if e != nil {
		fail(422, e.Error())
		return
	}
	if r.URL.Path == "/install" || r.URL.Path == "/rollback" {
		w.WriteHeader(202)
	}
	_ = json.NewEncoder(w).Encode(m.view)
}

func Run() error {
	account, e := user.LookupGroup("gfw")
	if e != nil {
		return e
	}
	gid, e := strconv.Atoi(account.Gid)
	if e != nil || gid <= 0 {
		return errors.New("need gfw group")
	}
	if e = os.Chown(runDir, 0, gid); e != nil {
		return e
	}
	m, e := open(stateDir, runDir, system{stateDir}, githubClient())
	if e != nil {
		return e
	}
	if e = os.Remove(Socket); e != nil && !os.IsNotExist(e) {
		return e
	}
	l, e := net.Listen("unix", Socket)
	if e != nil {
		return e
	}
	defer l.Close()
	if e = os.Chown(Socket, 0, gid); e != nil {
		return e
	}
	if e = os.Chmod(Socket, 0660); e != nil {
		return e
	}
	server := http.Server{Handler: m, ReadTimeout: 10 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 30 * time.Second}
	// systemd restarts the updater with the installed binary only after commit.
	m.restart = func() { time.AfterFunc(time.Second, func() { _ = server.Close() }) }
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			if err := m.tick(); err != nil {
				return err
			}
		}
	}
}

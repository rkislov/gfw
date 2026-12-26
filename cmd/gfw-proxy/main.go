// Optional service controller. Its only API is a systemd-owned local socket.
// Confirmed state survives restart. Unconfirmed state exists only in RAM.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

type controller struct {
	sync.Mutex
	engine, dir string
	confirmed   proxy.Config
	access      *accessLog
	state       proxy.State
	process     *exec.Cmd
	done        chan struct{}
	timeout     time.Duration
}

func (c *controller) command(check bool) *exec.Cmd {
	file := filepath.Join(c.dir, "native.conf")
	args := []string{"-db", "-f", file}
	if c.engine == "nginx" {
		args = []string{"-e", "stderr", "-p", c.dir + "/", "-c", file, "-g", "daemon off;"}
		if check {
			args = append(args, "-t")
		}
	} else if check {
		args = []string{"-c", "-f", file}
	}
	return exec.Command("/usr/sbin/"+c.engine, args...)
}
func (c *controller) prepare(cfg proxy.Config) error {
	text, err := cfg.Render(c.engine)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	local := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			local[n.IP.String()] = true
		}
	}
	for _, s := range cfg.Servers {
		if local[s.Address] {
			return errors.New("сервер пула должен находиться на другом узле")
		}
	}
	for _, f := range cfg.Frontends {
		if !local[f.Address] {
			return errors.New("адрес точки входа не назначен этому шлюзу")
		}
	}
	stream := c.engine == "nginx" && strings.Contains(text, "stream {")
	if stream {
		for _, dir := range []string{"/usr/lib/nginx/modules", "/usr/lib64/nginx/modules", "/usr/share/nginx/modules"} {
			module := filepath.Join(dir, "ngx_stream_module.so")
			if _, err := os.Stat(module); err == nil {
				text = "load_module " + module + ";\n" + text
				break
			}
		}
	}
	if err := os.WriteFile(filepath.Join(c.dir, "native.conf"), []byte(text), 0600); err != nil {
		return err
	}
	cmd := c.command(true)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...).CombinedOutput()
	if err != nil {
		log.Printf("config check: %.1024s", output)
		if stream && strings.Contains(string(output), `unknown directive "stream"`) {
			return errors.New("нужен модуль NGINX Stream. В Ubuntu установите libnginx-mod-stream и повторите проверку")
		}
		return errors.New("конфигурация отклонена. Проверьте сертификаты и журнал службы gfw-" + c.engine)
	}
	return nil
}
func (c *controller) stop() {
	if c.process == nil {
		return
	}
	_ = c.process.Process.Signal(os.Interrupt)
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		_ = c.process.Process.Kill()
		<-c.done
	}
	c.process = nil
	c.access = nil
	c.state.Running = false
}
func (c *controller) launch(cfg proxy.Config) error {
	c.stop()
	if !cfg.Enabled {
		return nil
	}
	cmd := c.command(false)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if cfg.Settings.Logging {
		c.access = &accessLog{}
		cmd.Stdout = c.access
		cmd.WaitDelay = 2 * time.Second
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	c.process, c.done = cmd, done
	go func() { _ = cmd.Wait(); close(done) }()
	for range 24 {
		select {
		case <-done:
			return errors.New("процесс остановлен. Проверьте занятые порты и журнал службы")
		case <-time.After(100 * time.Millisecond):
		}
		ok := true
		for _, f := range cfg.Frontends {
			if f.Mode == "udp" {
				continue
			}
			conn, e := net.DialTimeout("tcp", net.JoinHostPort(f.Address, fmt.Sprint(f.Port)), 100*time.Millisecond)
			if e != nil {
				ok = false
				break
			}
			conn.Close()
		}
		if ok {
			select {
			case <-done:
				return errors.New("ошибка запуска службы")
			case <-time.After(220 * time.Millisecond):
			}
			c.state.Running = true
			return nil
		}
	}
	c.stop()
	return errors.New("точка входа не отвечает")
}
func (c *controller) restore(reason string) error {
	c.stop()
	c.state = proxy.State{Revision: rand.Text(), Config: c.confirmed, Message: reason}
	log.Print(reason)
	err := c.prepare(c.confirmed)
	if err == nil {
		err = c.launch(c.confirmed)
	}
	if err != nil {
		c.state.Message = "Не удалось запустить подтверждённый профиль. " + err.Error()
		log.Print(c.state.Message)
	}
	return err
}
func (c *controller) observe() {
	if c.state.Deadline > 0 && time.Now().Unix() >= c.state.Deadline {
		_ = c.restore("Время подтверждения истекло. Выполнен откат")
	} else if c.process != nil {
		select {
		case <-c.done:
			if c.state.Deadline > 0 {
				_ = c.restore("Процесс завершился. Выполнен откат")
			} else {
				c.stop()
				c.state.Message = "Служба остановлена. Проверьте журнал и примените профиль заново"
			}
		default:
		}
	}
}
func (c *controller) persist() error {
	data, err := json.Marshal(c.state.Config)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(c.dir, ".confirmed-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(c.dir, "confirmed.json"))
}
func (c *controller) change(action string, r proxy.Request) error {
	if r.Revision != c.state.Revision {
		return errors.New("состояние изменилось, обновите страницу")
	}
	if c.state.Deadline > 0 {
		switch action {
		case "rollback":
			return c.restore("Выполнен откат")
		case "confirm":
			if err := c.persist(); err != nil {
				return err
			}
			c.confirmed = c.state.Config
			c.state.Deadline = 0
			c.state.Message = "Настройки подтверждены"
			c.state.Revision = rand.Text()
			return nil
		default:
			return errors.New("сначала подтвердите или отмените текущее изменение")
		}
	}
	if action != "check" && action != "apply" {
		return errors.New("нет ожидающих изменений")
	}
	if err := c.prepare(r.Config); err != nil {
		return err
	}
	if action == "check" {
		return nil
	}
	if err := c.launch(r.Config); err != nil {
		return errors.Join(err, c.restore("Ошибка запуска. Возврат к предыдущему профилю"))
	}
	c.state.Config = r.Config
	c.state.Deadline = time.Now().Add(c.timeout).Unix()
	c.state.Revision = rand.Text()
	c.state.Message = "Проверьте доступность и подтвердите изменения"
	return nil
}
func (c *controller) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	action := r.URL.Path[1:]
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if !proxy.ValidAction(action) || r.Method != "POST" {
		fail(404, "нет операции")
		return
	}
	var input proxy.Request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF {
		fail(400, "ошибка формата")
		return
	}
	c.Lock()
	defer c.Unlock()
	c.observe()
	if action != "state" {
		if err := c.change(action, input); err != nil {
			fail(422, err.Error())
			return
		}
	}
	out := c.state
	if c.engine == "haproxy" && out.Running && action == "state" {
		out.Health = c.health()
	}
	if c.access != nil {
		stats := c.access.snapshot()
		out.Stats = &stats
	}
	if action == "check" {
		out.Message = "Проверка пройдена"
		if !input.Config.Enabled {
			out.Message = "Профиль выключен. Проверена структура настроек"
		}
	}
	_ = json.NewEncoder(w).Encode(out)
}
func main() {
	if len(os.Args) != 2 || !proxy.ValidEngine(os.Args[1]) || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != fmt.Sprint(os.Getpid()) || os.Geteuid() == 0 {
		log.Fatal("expected systemd socket activation without root")
	}
	f := os.NewFile(3, "systemd")
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	if _, ok := ln.(*net.UnixListener); !ok {
		log.Fatal("expected unix socket")
	}
	c := &controller{engine: os.Args[1], dir: "/var/lib/gfw-" + os.Args[1], timeout: 120 * time.Second}
	if err := os.MkdirAll(filepath.Join(c.dir, "tls"), 0700); err != nil {
		log.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.dir, "confirmed.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &c.confirmed); err != nil {
			log.Fatal(err)
		}
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	_ = c.restore("Загружен подтверждённый профиль")
	go func() {
		for range time.Tick(time.Second) {
			c.Lock()
			c.observe()
			c.Unlock()
		}
	}()
	s := http.Server{Handler: c, ReadTimeout: 5 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(s.Serve(ln))
}

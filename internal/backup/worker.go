package backup

import (
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const Socket = "/run/gfw-backup/control.sock"
const panelDir = "/var/lib/gfw"

// Never open controller-owned SQLite files or restore controller paths as root.
func Panel(mode string) error {
	switch mode {
	case "read":
		im := image{Files: files{}, Revisions: revisions{}}
		if err := collect(&im, "panel", panelDir); err != nil {
			return err
		}
		return gob.NewEncoder(os.Stdout).Encode(im)
	case "write", "undo":
		var f files
		if err := gob.NewDecoder(io.LimitReader(os.Stdin, maxPlain+(8<<20))).Decode(&f); err != nil {
			return err
		}
		if mode == "write" {
			if err := reconcilePanel(f, panelDir); err != nil {
				return err
			}
		}
		return install(f, "panel", panelDir, -1)
	}
	return invalid
}
func panelChild(uid, gid int) func(*image, bool) error {
	return func(im *image, write bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		mode := "read"
		if write {
			mode = "write"
			if im.Undo {
				mode = "undo"
			}
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/gfw-agent", "backup-panel", mode)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		cmd.Stderr = os.Stderr
		if write {
			f := files{}
			for name, b := range im.Files {
				if len(name) > 6 && name[:6] == "panel/" {
					f[name] = b
				}
			}
			in, e := cmd.StdinPipe()
			if e != nil {
				return e
			}
			if e = cmd.Start(); e != nil {
				return e
			}
			e = gob.NewEncoder(in).Encode(f)
			in.Close()
			return errors.Join(e, cmd.Wait())
		}
		out, e := cmd.StdoutPipe()
		if e != nil {
			return e
		}
		if e = cmd.Start(); e != nil {
			return e
		}
		var data image
		e = gob.NewDecoder(io.LimitReader(out, maxPlain+(8<<20))).Decode(&data)
		out.Close()
		if err := errors.Join(e, cmd.Wait()); err != nil {
			return err
		}
		for name, b := range data.Files {
			if len(name) <= 6 || name[:6] != "panel/" || !allowed(name) {
				return invalid
			}
			im.Files[name] = b
		}
		for label, v := range data.Revisions {
			im.Revisions[label] = v
		}
		return nil
	}
}
func units(action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	args := []string{action, "gfwd.service", "gfw-agent.service"}
	if action == "start" {
		args = append([]string{"--no-block"}, args...)
	}
	return exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Run()
}
func agentReady() bool {
	if _, e := os.Stat("/var/lib/gfw-agent/restore-from.json"); !os.IsNotExist(e) {
		return false
	}
	conn, e := net.DialTimeout("unix", "/run/gfw-agent/agent.sock", time.Second)
	if e != nil {
		return false
	}
	conn.Close()
	return true
}
func systemManager() (*manager, error) {
	account, err := user.Lookup("gfw")
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid == 0 {
		return nil, invalid
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || gid == 0 {
		return nil, invalid
	}
	m, err := open("/var/lib/gfw-backup", layout{map[string]string{"agent": "/var/lib/gfw-agent", "etc": "/etc", "nginx": "/var/lib/private/gfw-nginx", "haproxy": "/var/lib/private/gfw-haproxy"}, gid, panelChild(uid, gid)})
	if err != nil {
		return nil, err
	}
	return m, nil
}
func Run() error {
	m, err := systemManager()
	if err != nil {
		return err
	}
	gid := m.layout.group
	m.services = units
	m.ready = agentReady
	if m.Pending != nil {
		if err = m.rollback("restart"); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
	}
	if err = os.Remove(Socket); err != nil && !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", Socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chown(filepath.Dir(Socket), 0, gid); err != nil {
		return err
	}
	if err = os.Chown(Socket, 0, gid); err != nil {
		return err
	}
	if err = os.Chmod(Socket, 0660); err != nil {
		return err
	}
	if addr := os.Getenv("NOTIFY_SOCKET"); addr != "" {
		conn, e := net.Dial("unixgram", addr)
		if e != nil {
			return e
		}
		_, e = conn.Write([]byte("READY=1"))
		conn.Close()
		if e != nil {
			return e
		}
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if err := m.tick(); err != nil {
				slog.Error("backup watchdog", "error", err)
			}
		}
	}()
	srv := http.Server{Handler: m, ReadTimeout: 100 * time.Second, WriteTimeout: 130 * time.Second, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	return srv.Serve(listener)
}

package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

var proxyFile = regexp.MustCompile(`^(confirmed\.json|tls/[A-Za-z][A-Za-z0-9_-]{0,47}\.pem)$`)

const proxyLimit = 4 << 20

// One sealed snapshot per service. Missing sections in pre-42 backups are ignored.
// Only the profile and named PEMs enter the archive, never runtime files or sockets.
func proxyRead(dir string) (files, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	names := []string{"confirmed.json"}
	if st, e := root.Lstat("tls"); e == nil {
		if !st.IsDir() {
			return nil, invalid
		}
		tls, e := root.Open("tls")
		if e != nil {
			return nil, e
		}
		entries, e := tls.ReadDir(1025)
		tls.Close()
		if e != nil && !errors.Is(e, io.EOF) {
			return nil, e
		}
		if len(entries) > 1024 {
			return nil, tooLarge
		}
		for _, item := range entries {
			if proxyFile.MatchString("tls/" + item.Name()) {
				names = append(names, "tls/"+item.Name())
			}
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	res := files{}
	remaining := int64(32 << 20)
	for _, n := range names {
		st, e := root.Lstat(n)
		if os.IsNotExist(e) && n == "confirmed.json" {
			continue
		}
		if e != nil || !st.Mode().IsRegular() {
			return nil, invalid
		}
		f, e := root.OpenFile(n, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(f, min(remaining, proxyLimit)+1))
		f.Close()
		if e != nil {
			return nil, e
		}
		remaining -= int64(len(b))
		if remaining < 0 || len(b) > proxyLimit {
			return nil, tooLarge
		}
		res[n] = b
	}
	return res, nil
}
func (l layout) proxyFiles(f files, mode string) error {
	for _, id := range []string{"nginx", "haproxy"} {
		key := "plugins/" + id + ".json"
		dir := l.dirs[id]
		if mode == "read" {
			if dir == "" {
				continue
			}
			data, err := proxyRead(dir)
			if os.IsNotExist(err) {
				if _, e := os.Stat(dir); os.IsNotExist(e) {
					continue
				}
			}
			if err != nil {
				return err
			}
			f[key], err = json.Marshal(data)
			if err != nil {
				return err
			}
			continue
		}
		raw, ok := f[key]
		if !ok {
			continue
		}
		var data files
		if len(raw) > 48<<20 || json.Unmarshal(raw, &data) != nil || data == nil {
			return invalid
		}
		for name, b := range data {
			if !proxyFile.MatchString(name) || len(b) > proxyLimit {
				return invalid
			}
			if name == "confirmed.json" {
				var cfg proxy.Config
				if json.Unmarshal(b, &cfg) != nil || cfg.Validate(id) != nil {
					return invalid
				}
			}
		}
		if _, err := os.Stat(dir); err != nil {
			if os.IsNotExist(err) && len(data) == 0 {
				continue
			}
			return fmt.Errorf("подготовьте каталог плагина gfw-%s перед восстановлением", id)
		}
		if mode == "check" {
			continue
		}
		if err := proxyWrite(dir, data, mode == "undo"); err != nil {
			return err
		}
		if strings.HasPrefix(dir, "/var/lib/private/") {
			if _, e := os.Stat("/usr/lib/systemd/system/gfw-" + id + ".service"); e == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				err := exec.CommandContext(ctx, "/usr/bin/systemctl", "try-restart", "gfw-"+id+".service").Run()
				cancel()
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func proxyWrite(dir string, data files, undo bool) error {
	current, err := proxyRead(dir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil {
		return err
	}
	owner := st.Sys().(*syscall.Stat_t)
	// StateDirectory uses a dynamic UID. Preserve its current host mapping.
	for name, b := range data {
		if !proxyFile.MatchString(name) {
			return invalid
		}
		tmp := fmt.Sprintf(".restore-%x", random(12))
		file, e := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		if _, e = file.Write(b); e == nil {
			e = file.Chown(int(owner.Uid), int(owner.Gid))
		}
		e = errors.Join(e, file.Sync(), file.Close())
		if e == nil {
			e = root.Rename(tmp, name)
		}
		if e != nil {
			root.Remove(tmp)
			return e
		}
	}
	for name := range current {
		if _, ok := data[name]; !ok && (undo || name == "confirmed.json") {
			if e := root.Remove(name); e != nil {
				return e
			}
		}
	}
	return syncDir(dir)
}

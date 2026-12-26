package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/backup"
	"golang.org/x/sys/unix"
)

const stateDir = "/var/lib/gfw-update"
const runDir = "/run/gfw-update"
const Socket = runDir + "/control.sock"

func atomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".write-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

func command(program string, args ...string) (string, error) {
	timeout := 4 * time.Minute
	if program == "/usr/bin/dpkg-query" || len(args) > 0 && (args[0] == "-q" || args[0] == "is-active" || args[0] == "show" || args[0] == "-qa") {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	out, e := cmd.Output()
	if e != nil {
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			slog.Error("update command", "program", program, "stderr", string(exit.Stderr))
		}
		return "", fmt.Errorf("ошибка %s, см. журнал gfw-update", filepath.Base(program))
	}
	return strings.TrimSpace(string(out)), nil
}

var pkgRE = regexp.MustCompile(`^gfw ([0-9.a-z~]+)-([1-9][0-9]{0,5})\.(altp10|altp11|ubuntu26\.04) (amd64|arm64|x86_64|aarch64)$`)

func parsePackage(s, arch string) (Platform, error) {
	m := pkgRE.FindStringSubmatch(s)
	invalid := errors.New("неподдерживаемая версия или архитектура пакета GFW")
	if m == nil {
		return Platform{}, invalid
	}
	p := Platform{Target: m[3], Arch: m[4], Version: strings.Replace(m[1], "~", "-", 1), Build: m[2]}
	if _, ok := versionParts(p.Version); !ok {
		return Platform{}, invalid
	}
	if p.Target != "ubuntu26.04" {
		arch = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
	}
	if p.Arch != arch {
		return Platform{}, invalid
	}
	return p, nil
}
func installed() (Platform, error) {
	var s string
	var e error
	if _, err := os.Stat("/etc/altlinux-release"); err == nil {
		s, e = command("/usr/bin/rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}", "gfw")
	} else {
		s, e = command("/usr/bin/dpkg-query", "-W", "-f=${Package} ${Version} ${Architecture} ${Status}", "gfw")
		if !strings.HasSuffix(s, " install ok installed") {
			return Platform{}, errors.New("нужна завершённая установка пакета GFW")
		}
		s = strings.TrimSuffix(s, " install ok installed")
	}
	if e != nil {
		return Platform{}, e
	}
	return parsePackage(s, runtime.GOARCH)
}

func verifyFile(path string, c Candidate) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || fmt.Sprintf("%x", h.Sum(nil)) != c.SHA {
		return errors.New("повреждён локальный пакет")
	}
	return nil
}

// Inspect package metadata only after checking both the signature and the digest.
func verifyPackage(path string, c Candidate) error {
	return verifyNamedPackage(path, c, "gfw")
}

func verifyNamedPackage(path string, c Candidate, name string) error {
	if err := verifyFile(path, c); err != nil {
		return err
	}
	var info string
	var err error
	if strings.HasSuffix(path, ".deb") {
		info, err = command("/usr/bin/dpkg-deb", "-W", "--showformat=${Package} ${Version} ${Architecture}", path)
	} else {
		info, err = command("/usr/bin/rpm", "-qp", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}", path)
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(info, name+" ") {
		return errors.New("неверное имя пакета")
	}
	p, err := parsePackage("gfw"+info[len(name):], runtime.GOARCH)
	if err != nil || name+strings.TrimPrefix(p.name(p.Version), "gfw") != c.Name || p.Version != c.Version {
		return errors.New("метаданные пакета не совпали с выпуском")
	}
	return nil
}
func packageCommand(path string, undo, test bool) error {
	var args []string
	program := "/usr/bin/rpm"
	if strings.HasSuffix(path, ".deb") {
		program = "/usr/bin/dpkg"
		if test {
			args = append(args, "--dry-run")
		}
		args = append(args, "--force-confold", "--install")
	} else {
		args = []string{"-U"}
		if test {
			args = append(args, "--test")
		}
		if undo {
			args = append(args, "--oldpackage", "--replacepkgs")
		}
	}
	_, e := command(program, append(args, path)...)
	return e
}
func enoughSpace(dirs ...string) error {
	for _, dir := range dirs {
		var st unix.Statfs_t
		if unix.Statfs(dir, &st) != nil || uint64(st.Bavail)*uint64(st.Bsize) < 2<<30 {
			return errors.New("нужно не менее 2 ГиБ свободного места для установки и отката")
		}
	}
	return nil
}

type system struct{ dir string }

func (s system) prepare(g github, old Platform, next Candidate) (Candidate, error) {
	if e := enoughSpace(s.dir, "/var/lib/gfw-backup", "/usr"); e != nil {
		return Candidate{}, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), downloadBudget)
	defer cancel()
	prev := Candidate{Version: old.Version, Name: old.name(old.Version)}
	var e error
	prev.SHA, e = g.checksum(ctx, prev.Version, prev.Name)
	if e != nil {
		return prev, fmt.Errorf("пакет для отката недоступен: %w", e)
	}
	if e = prune(s.dir, prev, next); e != nil {
		return prev, e
	}
	for _, c := range []Candidate{prev, next} {
		if e = g.download(ctx, c, s.dir); e != nil {
			return prev, e
		}
	}
	if e = ctx.Err(); e != nil {
		return prev, e
	}
	for _, c := range []Candidate{prev, next} {
		path := filepath.Join(s.dir, c.Name)
		if e = os.Rename(partial(s.dir, c), path); e != nil {
			return prev, e
		}
		if e = verifyPackage(path, c); e != nil {
			return prev, e
		}
	}
	if e = syncDir(s.dir); e != nil {
		return prev, e
	}
	if e = packageCommand(filepath.Join(s.dir, next.Name), false, true); e != nil {
		return prev, e
	}
	return prev, nil
}
func (s system) install(c Candidate, undo bool) error {
	path := filepath.Join(s.dir, c.Name)
	if e := verifyFile(path, c); e != nil {
		return e
	}
	if e := packageCommand(path, undo, false); e != nil {
		return e
	}
	p, e := installed()
	if e != nil || p.name(p.Version) != c.Name {
		return errors.New("версия установленного пакета не совпала с ожидаемой")
	}
	return nil
}
func (system) services(action string) error {
	_, e := command("/usr/bin/systemctl", action, "gfwd.service", "gfw-agent.service", "gfw-backup.service")
	return e
}
func (system) ready(c Candidate) bool {
	p, e := installed()
	if e != nil || p.name(p.Version) != c.Name {
		return false
	}
	if _, e := os.Stat("/var/lib/gfw-agent/restore-from.json"); !os.IsNotExist(e) {
		return false
	}
	for _, addr := range []string{backup.Socket, "/run/gfw-agent/agent.sock"} {
		conn, e := net.DialTimeout("unix", addr, time.Second)
		if e != nil {
			return false
		}
		conn.Close()
	}
	_, e = command("/usr/bin/systemctl", "is-active", "--quiet", "gfwd.service")
	return e == nil
}
func (s system) lock() (io.Closer, error) { return backup.LockUpdate() }
func (s system) snapshot(actor, password string) (string, error) {
	return backup.BeforeUpdate(s.dir, actor, password)
}
func (s system) restore(id string) error  { return backup.UndoUpdate(s.dir, id) }
func (system) current() (Platform, error) { return installed() }

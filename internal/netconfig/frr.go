package netconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/routing"
)

const frrDir = runDir + "/routing"
const frrHelper = "/usr/libexec/gfw-frr"
const frrMarker = "/usr/share/gfw/integrations/frr/NOTICE"

func (a Advanced) routingDaemon() daemon {
	p, err := routing.Compile(a.FRR)
	if err != nil {
		return daemon{id: "frr", program: "vtysh"}
	}
	args := []string{"", ""}
	if a.FRR.MasterOnly && a.VRRP != nil {
		args = []string{a.VRRP.Interface, a.VRRP.VIP}
	}
	return daemon{"frr", "vtysh", p.Text, append(args, p.Daemons...)}
}

var secretRef = regexp.MustCompile(`@([A-Za-z][A-Za-z0-9_-]{0,31})@`)
var secretValue = regexp.MustCompile(`^[A-Za-z0-9_+-]{1,16}$`)

func resolveKeys(s string) (string, error) {
	for _, m := range secretRef.FindAllStringSubmatch(s, -1) {
		file := "/etc/gfw/frr-keys/" + m[1]
		fi, e := os.Lstat(file)
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 17 {
			return "", fmt.Errorf("FRR: нужен закрытый файл ключа %s с правами 0600", file)
		}
		raw, e := os.ReadFile(file)
		key := strings.TrimSuffix(string(raw), "\n")
		if e != nil || !secretValue.MatchString(key) {
			return "", errors.New("FRR: ключ OSPFv2 должен содержать 1–16 символов A–Z, a–z, 0–9, _, + или -")
		}
		s = strings.ReplaceAll(s, m[0], key)
	}
	return s, nil
}

// Only the read-only, allowlisted vtysh subprocess needs access to FRR sockets.
// The agent runs without DAC override and must not join frrvty itself.
func queryFRR(ctx context.Context, cmd string) ([]byte, error) {
	path, err := networkBinary("vtysh")
	if err != nil {
		return nil, err
	}
	return tool(ctx, "setpriv", "--groups=frr,frrvty", path, "--config_dir", frrDir, "--vty_socket", "/run/frr/gfw", "-c", cmd)
}

func (d daemon) frrPrepare(ctx context.Context, start bool) error {
	if _, e := os.Stat(frrMarker); e != nil {
		return errors.New("установите системный плагин FRRouting")
	}
	if unitActive(ctx, "frr.service") {
		return errors.New("FRR: уже работает системная служба frr.service. Проверьте конфигурацию ОС до включения плагина")
	}
	if _, err := networkBinary("setpriv"); err != nil {
		return err
	}
	if d.config == "" || len(d.args) < 3 {
		return errors.New("FRR: отсутствует профиль")
	}
	for _, p := range append([]string{frrHelper, "/usr/lib/frr/frrinit.sh", "/usr/lib/frr/zebra"}, daemonFiles(d.args[2:])...) {
		if f, e := os.Stat(p); e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0111 == 0 {
			return fmt.Errorf("FRR: недоступен %s", p)
		}
	}
	body, e := resolveKeys(d.config)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(runDir, 0700); e != nil {
		return e
	}
	if e = validateRoot(runDir); e != nil {
		return e
	}
	tmp, e := os.CreateTemp(runDir, ".frr-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.WriteString(body)
	if err := tmp.Close(); err != nil {
		return err
	}
	if e != nil {
		return e
	}
	if _, e = tool(ctx, "vtysh", "--config_dir", runDir, "-C", "-f", tmp.Name()); e != nil {
		return errors.New("FRR: vtysh отклонил конфигурацию. Проверьте возможности установленной версии")
	}
	if !start {
		return nil
	}
	group, e := user.LookupGroup("frr")
	if e != nil {
		return e
	}
	gid, e := strconv.Atoi(group.Gid)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(frrDir, 0700); e != nil {
		return e
	}
	if e = os.Chown(frrDir, 0, gid); e != nil {
		return e
	}
	if e = os.Chmod(frrDir, 0750); e != nil {
		return e
	}
	var daemons strings.Builder
	daemons.WriteString("vtysh_enable=yes\n")
	for _, name := range d.args[2:] {
		fmt.Fprintf(&daemons, "%s=yes\n%s_options=\"-A 127.0.0.1 -P 0\"\n", name, name)
	}
	for file, data := range map[string]string{"daemons": daemons.String(), "frr.conf": body, "vtysh.conf": "service integrated-vtysh-config\n"} {
		path := filepath.Join(frrDir, file)
		if e = replaceFile(path, &File{Body: data, Mode: 0640}); e != nil {
			return e
		}
		if e = os.Chown(path, 0, gid); e != nil {
			return e
		}
		if e = os.Chmod(path, 0640); e != nil {
			return e
		}
	}
	_, e = tool(ctx, "systemd-run", "--quiet", "--collect", "--unit="+d.unit(), "-p", "Type=exec", "-p", "BindReadOnlyPaths="+frrDir+":/etc/frr/gfw", "-p", "Restart=on-failure", "-p", "RestartSec=5s", "-p", "TimeoutStopSec=15s", frrHelper, d.args[0], d.args[1])
	if e != nil {
		return e
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if d.frrReady(ctx) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("FRR: не запущены выбранные демоны")
}
func daemonFiles(names []string) []string {
	var files []string
	for _, n := range names {
		files = append(files, "/usr/lib/frr/"+n)
	}
	return files
}
func hasVIP(name, vip string) bool {
	i, e := net.InterfaceByName(name)
	if e != nil {
		return false
	}
	as, _ := i.Addrs()
	for _, a := range as {
		if strings.SplitN(a.String(), "/", 2)[0] == vip {
			return true
		}
	}
	return false
}
func (d daemon) frrReady(ctx context.Context) bool {
	if len(d.args) < 3 || !unitActive(ctx, d.unit()) {
		return false
	}
	if d.args[0] != "" && !hasVIP(d.args[0], d.args[1]) {
		return true
	}
	out, e := queryFRR(ctx, "show daemons")
	if e != nil {
		return false
	}
	for _, n := range append([]string{"zebra"}, d.args[2:]...) {
		if !strings.Contains(" "+strings.Join(strings.Fields(string(out)), " ")+" ", " "+n+" ") {
			return false
		}
	}
	return true
}

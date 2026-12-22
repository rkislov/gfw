package netconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The package supplies an optional, read-only bind in the service's own
// mount namespace. Removing this file exposes the original OS configuration.
const clockProfile = "/var/lib/gfw-agent/chrony-gfw.conf"
const clockHeader = "# Managed by GFW: chrony v1\n"

func clockUnit() string {
	for _, name := range []string{"chrony.service", "chronyd.service"} {
		if _, err := os.Stat("/usr/lib/systemd/system/" + name + ".d/50-gfw-clock.conf"); err == nil {
			_, active := os.Stat("/etc/systemd/system/multi-user.target.wants/" + name)
			_, owned := os.Lstat(clockProfile)
			if active == nil || owned == nil {
				return name
			}
		}
	}
	return ""
}

func clockDirectives(n *Clock) []string {
	var lines []string
	for _, s := range n.Servers {
		lines = append(lines, "server "+s+" iburst")
	}
	for _, p := range n.clients() {
		lines = append(lines, "allow "+p)
	}
	if len(n.clients()) == 0 {
		lines = append(lines, "port 0")
	}
	return lines
}

// chronyd -p expands includes. Leave OS drift, RTC, leap, key, logging and
// privilege settings in effect. Never merge DHCP/cloud sources or other ACLs.
func clockConfig(base string, directives []string) (string, error) {
	var out strings.Builder
	out.WriteString(clockHeader)
	for _, line := range strings.Split(base, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "pool", "server", "peer", "sourcedir", "allow", "deny", "port":
			continue
		case "include", "confdir", "refclock", "local", "broadcast", "initstepslew":
			return "", fmt.Errorf("chrony: проверьте нестандартную директиву %s перед передачей управления", f[0])
		}
		out.WriteString(line + "\n")
	}
	out.WriteString(strings.Join(directives, "\n") + "\n")
	return out.String(), nil
}

func (d daemon) systemProfile(ctx context.Context) (string, error) {
	if err := validateRoot(filepath.Dir(clockProfile)); err != nil {
		return "", err
	}
	if _, err := networkBinary("chronyc"); err != nil {
		return "", err
	}
	unit := d.unit()
	if unit == "" || !unitActive(ctx, unit) && !hasClockProfile() {
		return "", errors.New("для управления chrony запустите системную службу")
	}
	if unitActive(ctx, "gfw-net-ntp.service") {
		return "", errors.New("уже работает отдельный экземпляр NTP GFW")
	}
	props, err := tool(ctx, "systemctl", "show", "-p", "BindReadOnlyPaths", "--value", unit)
	if err != nil || !strings.Contains(string(props), clockProfile+":") {
		return "", errors.New("chrony: не загружена конфигурация systemd для GFW")
	}
	if _, err = tool(ctx, "chronyd", append([]string{"-p"}, d.args...)...); err != nil {
		return "", errors.New("chronyd отклонил параметры времени")
	}
	raw, err := tool(ctx, "chronyd", "-p")
	if err != nil {
		return "", errors.New("chronyd не смог проверить исходную конфигурацию")
	}
	return clockConfig(string(raw), d.args)
}

func currentClockFile() (*File, error) {
	f, err := configFile(clockProfile)
	if err != nil {
		return nil, err
	}
	if f != nil && !strings.HasPrefix(f.Body, clockHeader) {
		return nil, errors.New("файл профиля chrony занят вне GFW")
	}
	return f, nil
}
func hasClockProfile() bool { f, err := currentClockFile(); return err == nil && f != nil }

func (d daemon) applyClock(ctx context.Context, remove bool) error {
	old, err := currentClockFile()
	if err != nil {
		return err
	}
	var next *File
	if !remove {
		body, err := d.systemProfile(ctx)
		if err != nil {
			return err
		}
		next = &File{Body: body, Mode: 0600}
	}
	if sameFile(old, next) && unitActive(ctx, d.unit()) {
		return nil
	}
	if err = replaceFile(clockProfile, next); err != nil {
		return err
	}
	if _, err = tool(ctx, "systemctl", "restart", d.unit()); err != nil {
		restore := replaceFile(clockProfile, old)
		_, restart := tool(ctx, "systemctl", "restart", d.unit())
		return errors.Join(err, restore, restart)
	}
	return nil
}

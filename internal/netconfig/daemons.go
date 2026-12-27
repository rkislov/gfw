package netconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Transient units survive an agent restart. They are reconstructed from the
// confirmed journal on boot. Only GFW's own units can be stopped here.
const runDir = "/run/gfw-net"

type daemon struct {
	id, program, config string
	args                []string
}

func (d daemon) unit() string {
	if d.id == "chrony" {
		return d.program
	}
	return "gfw-net-" + d.id + ".service"
}
func (a Advanced) daemons(netplan bool) []daemon {
	var jobs []daemon
	if a.FRR != nil && a.FRR.Enabled {
		jobs = append(jobs, a.routingDaemon())
	}
	if a.VRRP != nil {
		if a.VRRP.Conntrack {
			jobs = append(jobs, a.VRRP.conntrackDaemon())
		}
		jobs = append(jobs, a.VRRP.daemon())
	}
	if u := a.Uplink; u != nil {
		metric := strconv.Itoa(u.Metric)
		switch u.Mode {
		case "dhcp":
			if !netplan {
				jobs = append(jobs, daemon{"dhcp", "dhcpcd", "noipv4ll\nnohook resolv.conf,ntp.conf,hostname\n", []string{"-4", "-B", "-f", runDir + "/dhcp.conf", "-m", metric, "-t", "0", u.Interface}})
			}
		case "pppoe":
			jobs = append(jobs, daemon{"pppoe", "pppd", "", []string{"nodetach", "noauth", "persist", "maxfail", "0", "holdoff", "5", "plugin", "rp-pppoe.so", "nic-" + u.Interface, "ifname", PPPName, "user", u.User, "mtu", "1492", "mru", "1492", "noipdefault", "defaultroute", "defaultroute-metric", metric}})
		}
	}
	if r := a.Relay; r != nil {
		jobs = append(jobs, daemon{"relay", "dhcrelay", "", []string{"-4", "-d", "--no-pid", "-id", r.Interface, "-iu", r.Upstream, r.Server}})
	}
	if n := a.NTP; n != nil {
		// Use chronyd's native directive arguments and default runtime directory.
		// Ubuntu's chronyd profile cannot read files under /run/gfw-net.
		args := append([]string{"-n", "cmdport 0"}, clockDirectives(n)...)
		jobs = append(jobs, daemon{"ntp", "chronyd", "", args})
	}
	if len(a.RA) > 0 {
		var body strings.Builder
		for _, r := range a.RA {
			fmt.Fprintf(&body, "interface %s { AdvSendAdvert on; MinRtrAdvInterval 10; MaxRtrAdvInterval 30; prefix %s { AdvOnLink on; AdvAutonomous on; }; };\n", r.Interface, r.Prefix)
		}
		jobs = append(jobs, daemon{"ra", "radvd", body.String(), []string{"-n", "-C", runDir + "/ra.conf", "-p", runDir + "/ra.pid"}})
	}
	return jobs
}
func networkBinary(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(dir, name)
		if st, e := os.Stat(path); e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("установите системную утилиту %s", name)
}
func tool(parent context.Context, name string, args ...string) ([]byte, error) {
	path, e := networkBinary(name)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	return command(ctx, path, args...)
}
func unitActive(ctx context.Context, name string) bool {
	_, e := tool(ctx, "systemctl", "is-active", "--quiet", name)
	return e == nil
}
func (d daemon) preflight(ctx context.Context) error {
	if d.id == "chrony" {
		_, e := d.systemProfile(ctx)
		return e
	}
	for _, v := range []string{"systemctl", "systemd-run", d.program} {
		if _, e := networkBinary(v); e != nil {
			return e
		}
	}
	if _, err := tool(ctx, "systemctl", "show", "--property=Version", "--value"); err != nil {
		return fmt.Errorf("служба systemd недоступна: %w", err)
	}
	if d.id == "frr" {
		return d.frrPrepare(ctx, false)
	}
	if d.id == "pppoe" {
		if info, err := os.Stat("/dev/ppp"); err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return errors.New("PPPoE: нужен /dev/ppp и поддержка PPP в ядре")
		}
	}
	if d.id == "vrrp" && strings.Contains(d.config, "gfw_lease") {
		if _, err := leaseRequest(); err != nil {
			return err
		}
	}
	conflicts := map[string][]string{
		"conntrackd": {"conntrackd"},
		"ntp":        {"chronyd", "chrony", "ntpd", "ntp", "systemd-timesyncd", "ntpsec"},
		"relay":      {"dhcrelay", "isc-dhcp-relay", "isc-dhcp-server"},
		"ra":         {"radvd"},
		"vrrp":       {"keepalived"},
		"dhcp":       {"dhcpcd"},
	}
	for _, n := range conflicts[d.id] {
		if unitActive(ctx, n+".service") {
			return fmt.Errorf("служба %s уже запущена вне GFW, сначала перенесите её настройки", n)
		}
	}
	return nil
}
func (d daemon) stop(ctx context.Context) error {
	if d.id == "chrony" {
		return d.applyClock(ctx, true)
	}
	// A unit may already have been collected after a crash or a reboot.
	state, e := tool(ctx, "systemctl", "list-units", "--all", "--plain", "--no-pager", "--no-legend", d.unit())
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(state)) == "" {
		return nil
	}
	_, e = tool(ctx, "systemctl", "stop", d.unit())
	return e
}
func (d daemon) start(ctx context.Context) error {
	if d.id == "frr" {
		return d.frrPrepare(ctx, true)
	}
	if d.id == "chrony" {
		return d.applyClock(ctx, false)
	}
	program, e := networkBinary(d.program)
	if e != nil {
		return e
	}
	if d.config != "" {
		if e = os.MkdirAll(runDir, 0700); e != nil {
			return e
		}
		if e = validateRoot(runDir); e != nil {
			return e
		}
		if e = replaceFile(runDir+"/"+d.id+".conf", &File{Body: d.config, Mode: 0600}); e != nil {
			return e
		}
	}
	if d.id == "vrrp" {
		if _, e = tool(ctx, "keepalived", "-t", "-f", runDir+"/vrrp.conf"); e != nil {
			return fmt.Errorf("проверка keepalived: %w", e)
		}
	}
	args := []string{"--quiet", "--collect", "--unit=" + d.unit(), "--property=Type=exec", "--property=Restart=on-failure", "--property=RestartSec=5s", "--property=TimeoutStopSec=5s", program}
	_, e = tool(ctx, "systemd-run", append(args, d.args...)...)
	return e
}
func stopJobs(ctx context.Context, a, b []daemon) error {
	var problems []error
	stopped := map[string]bool{}
	for _, d := range append(a, b...) {
		if stopped[d.id] {
			continue
		}
		stopped[d.id] = true
		if e := d.stop(ctx); e != nil {
			problems = append(problems, e)
		}
	}
	return errors.Join(problems...)
}

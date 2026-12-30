package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func ctl(ctx context.Context, line string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	args := append([]string{"-s", Socket}, strings.Fields(line)...)
	b, e := exec.CommandContext(ctx, "/usr/bin/vppctl", args...).CombinedOutput()
	s := strings.TrimSpace(string(b))
	if e != nil {
		return "", fmt.Errorf("vppctl: %w: %.180s", e, s)
	}
	return s, nil
}

func checkLinks(ctx context.Context, c Config) error {
	ns, e := os.Stat("/run/netns/" + Namespace)
	if e != nil {
		return e
	}
	self, e := os.Stat("/proc/self/ns/net")
	if e != nil || os.SameFile(ns, self) {
		return errors.New("нужен отдельный netns gfw-fast")
	}
	a := Inspect()
	if e := a.CheckCPU(c.CPU); e != nil {
		return e
	}
	if !a.VPP {
		return errors.New("установите VPP")
	}
	if c.Engine == "dpdk" {
		if err := a.CheckPCI(c.PCI); err != nil {
			return err
		}
	}
	if c.Inline != nil {
		if e := a.checkFabric(c); e != nil {
			return e
		}
		if e := checkReturnMode(ctx, c.Inline.ReturnOnly); e != nil {
			return e
		}
		if e := fabricGuard(ctx); e != nil {
			return e
		}
	}
	var names []string
	if c.Inline != nil || c.Engine == "af-xdp" || c.Engine == "af-packet" {
		names = append(names, "fast0", "fast1")
	}
	if c.Mirror {
		names = append(names, "fastmon", "fastids")
	}
	for _, name := range names {
		b, e := exec.CommandContext(ctx, "/usr/sbin/ip", "-n", Namespace, "-j", "-d", "address", "show", "dev", name).Output()
		var links []struct {
			Index int `json:"ifindex"`
			Peer  int `json:"link_index"`
			Link  string
			NetNS *int `json:"link_netnsid"`
			Info  struct {
				Kind string `json:"info_kind"`
			} `json:"linkinfo"`
			Flags     []string
			Master    string
			XDP       json.RawMessage
			Addresses []struct{ Scope string } `json:"addr_info"`
		}
		if e != nil || json.Unmarshal(b, &links) != nil || len(links) != 1 || links[0].Master != "" || len(links[0].XDP) > 0 {
			return fmt.Errorf("%s отсутствует, занят или уже использует XDP", name)
		}
		if c.Inline != nil {
			peer := map[string]string{"fast0": "lan0", "fast1": "wan0"}[name]
			l := links[0]
			read := func(field string) string {
				b, _ := os.ReadFile("/sys/class/net/" + peer + "/" + field)
				return strings.TrimSpace(string(b))
			}
			if l.Info.Kind != "veth" || l.NetNS == nil || l.Peer <= 0 || l.Index <= 0 || fmt.Sprint(l.Peer) != read("ifindex") || fmt.Sprint(l.Index) != read("iflink") || read("mtu") != "1500" {
				return fmt.Errorf("нужна отдельная пара veth %s ↔ %s с MTU 1500", peer, name)
			}
		}
		if peer := (map[string]string{"fastmon": "fastids", "fastids": "fastmon"})[name]; peer != "" {
			l := links[0]
			if l.NetNS != nil || l.Info.Kind != "veth" || l.Link != peer {
				return errors.New("для зеркала нужна отдельная пара veth fastmon и fastids внутри gfw-fast")
			}
		}
		up := false
		for _, f := range links[0].Flags {
			if f == "UP" {
				up = true
			}
		}
		if !up {
			return fmt.Errorf("включите %s в netns gfw-fast", name)
		}
		for _, a := range links[0].Addresses {
			if a.Scope != "link" {
				return fmt.Errorf("%s имеет адрес Linux", name)
			}
		}
	}
	return nil
}

// Start only a private child. Its interfaces stay down until the complete
// ordered policy has been acknowledged. Never connect to a stock VPP socket.
func run(ctx context.Context, c Config, p Plan, monitor func(context.Context) error) error {
	if e := checkLinks(ctx, c); e != nil {
		return e
	}
	if e := os.Mkdir(Dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(Dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("нужен закрытый каталог /run/gfw-fast")
	}
	lock, e := os.OpenFile(Dir+"/lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("VPP GFW уже запущен")
	}
	if _, e := os.Lstat(Socket); !os.IsNotExist(e) {
		return errors.New("проверьте предыдущий сокет VPP")
	}
	if e := os.WriteFile(Dir+"/active", []byte(c.Engine), 0600); e != nil {
		return e
	}
	defer os.Remove(Dir + "/active")
	file := Dir + "/startup.conf"
	if e := os.WriteFile(file, []byte(p.Startup), 0600); e != nil {
		return e
	}
	child := exec.Command("/usr/sbin/ip", "netns", "exec", Namespace, "/usr/bin/vpp", "-c", file)
	child.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	child.Stderr = os.Stderr
	if e := child.Start(); e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { child.Wait(); close(done); cancel() }()
	defer func() {
		if c.Engine == "af-xdp" {
			for _, n := range p.Ports {
				ctl(context.Background(), "delete interface af_xdp "+n)
			}
		}
		child.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			child.Process.Kill()
			<-done
		}
		os.Remove(Socket)
	}()
	timeout := time.Now().Add(12 * time.Second)
	for {
		if s, e := ctl(ctx, "show version"); e == nil && strings.Contains(strings.ToLower(s), "vpp") {
			break
		}
		if ctx.Err() != nil || time.Now().After(timeout) {
			return errors.New("VPP не запустился")
		}
		time.Sleep(100 * time.Millisecond)
	}
	for i, line := range append(p.Interfaces, p.Commands...) {
		out, e := ctl(ctx, line)
		if e != nil {
			return e
		}
		if c.Inline != nil && i < len(p.Interfaces) {
			if out != fmt.Sprintf("host-fast%d", i) {
				return fmt.Errorf("не подтверждён интерфейс host-fast%d: %.120s", i, out)
			}
			continue
		}
		if c.Inline != nil && line == "gfw audit gfw1 gfw0" {
			if out != "GFW audit enabled" {
				return fmt.Errorf("не подтверждён выходной аудит VPP")
			}
			continue
		}
		if line == "create host-interface name fastmon" && out == "host-fastmon" {
			continue
		}
		if i < len(p.Interfaces) && out == p.Ports[i] {
			continue
		}
		if strings.HasPrefix(line, "set acl-plugin acl ") {
			if out != fmt.Sprintf("ACL index:%d", strings.Count(strings.Join(p.Commands[:i-len(p.Interfaces)], "\n"), "set acl-plugin acl ")) {
				return fmt.Errorf("VPP ACL: %.160s", out)
			}
			continue
		}
		if out != "" {
			return fmt.Errorf("VPP, команда %d: %.180s", i+1, out)
		}
	}
	if c.Inline != nil {
		if err := checkPlacement(ctx, c); err != nil {
			return err
		}
		if err := attachFabric(ctx, p); err != nil {
			return err
		}
	}
	return monitor(ctx)
}

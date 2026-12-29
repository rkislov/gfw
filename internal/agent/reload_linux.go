package agent

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rkislov/gfw/internal/traffic"
)

// RunManagedAudit is only used by the independent, systemd-owned collector.
// path is the fixed package path, never a path from the management API.
func RunManagedAudit(ctx context.Context, dir, socket, path string) error {
	const name = "GFW_NETLINK_HANDOFF_V1"
	state := os.Getenv(name)
	os.Unsetenv(name)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	c, err := traffic.OpenService(dir, state)
	if err != nil {
		return err
	}
	return serveAudit(ctx, c, socket, reload, func(m *Manager, shutdown func() error) (bool, error) {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 ||
			os.Getenv("GFW_VPP_AUDIT") == "1" || !c.CanReload() {
			log.Print("audit reload deferred: check binary, VPP and queue state")
			return false, nil
		}
		m.mu.Lock()
		if m.dpi != nil {
			m.mu.Unlock()
			log.Print("audit reload deferred: L7 is active")
			return false, nil
		}
		m.auditReloading = true
		m.mu.Unlock()
		if err = shutdown(); err != nil {
			return true, errors.Join(err, c.Close())
		}
		next, err := c.CloseForExec(m.StopQueues)
		if err != nil {
			return true, err
		}
		return true, syscall.Exec(path, append([]string{path}, os.Args[1:]...), append(os.Environ(), name+"="+next))
	})
}

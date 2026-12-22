package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/rkislov/gfw/internal/policy"
)

// MigrateSafety explicitly changes the persisted LAN anti-lockout interface.
// The agent must be stopped so the journal lock proves there is no concurrent
// manager. This only changes startup metadata; the live nftables table is left
// intact so remote access remains available until a separately confirmed policy
// update replaces it.
func MigrateSafety(stateDir, envPath string, target policy.Safety) error {
	if err := target.Validate(); err != nil {
		return err
	}
	if !filepath.IsAbs(stateDir) || !filepath.IsAbs(envPath) {
		return errors.New("state and agent environment paths must be absolute")
	}
	link, err := net.InterfaceByName(target.LANInterface)
	if err != nil {
		return fmt.Errorf("LAN interface %s: %w", target.LANInterface, err)
	}
	if link.Flags&net.FlagLoopback != 0 || link.Flags&net.FlagUp == 0 {
		return errors.New("target LAN interface must be non-loopback and administratively UP")
	}
	addresses, err := link.Addrs()
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("target LAN interface %s must have an address", target.LANInterface)
	}

	d, err := openJournal(stateDir)
	if err != nil {
		return fmt.Errorf("stop gfw-agent before migration: %w", err)
	}
	defer d.close()
	old, err := d.load()
	if err != nil {
		return err
	}
	if old.Pending != nil {
		return errors.New("resolve the pending change before migrating LAN safety")
	}
	if old.Safety.ManagementPort != target.ManagementPort {
		return errors.New("management port migration is not supported; keep the existing port")
	}
	if old.Safety.LANInterface == "" {
		return errors.New("journal has no existing LAN safety interface")
	}
	if old.Safety.LANInterface == target.LANInterface {
		return errors.New("target LAN safety interface is already active")
	}

	info, err := os.Lstat(envPath)
	if err != nil {
		return fmt.Errorf("agent environment file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0027 != 0 {
		return errors.New("agent environment file must be a private regular file, not a symlink")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		return errors.New("agent environment file must be owned by root")
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		return err
	}
	updated, err := migrateLANEnv(string(raw), old.Safety.LANInterface, target.LANInterface)
	if err != nil {
		return err
	}

	// Persist the journal first. If interrupted before the environment rename,
	// rerunning this explicit command repairs the pair while the service remains
	// stopped; the daemon itself never starts with mismatched safety metadata.
	updatedJournal := old
	updatedJournal.Safety = target
	if err = d.save(updatedJournal); err != nil {
		return fmt.Errorf("persist safety migration: %w", err)
	}
	if err = atomicReplaceEnv(envPath, updated, info); err != nil {
		if rollbackErr := d.save(old); rollbackErr != nil {
			return errors.Join(fmt.Errorf("update agent environment: %w", err), fmt.Errorf("restore safety journal: %w", rollbackErr))
		}
		return fmt.Errorf("update agent environment: %w", err)
	}
	return nil
}

func migrateLANEnv(raw, oldLAN, newLAN string) (string, error) {
	lines := strings.SplitAfter(raw, "\n")
	found := 0
	for i, line := range lines {
		value := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if !strings.HasPrefix(value, "GFW_LAN_INTERFACE=") {
			continue
		}
		found++
		if strings.TrimPrefix(value, "GFW_LAN_INTERFACE=") != oldLAN {
			return "", errors.New("GFW_LAN_INTERFACE does not match the journal; migration stopped")
		}
		eol := ""
		if strings.HasSuffix(line, "\n") {
			eol = "\n"
			if strings.HasSuffix(line, "\r\n") {
				eol = "\r\n"
			}
		}
		lines[i] = "GFW_LAN_INTERFACE=" + newLAN + eol
	}
	if found != 1 {
		return "", fmt.Errorf("expected one GFW_LAN_INTERFACE setting, found %d", found)
	}
	return strings.Join(lines, ""), nil
}

func atomicReplaceEnv(path, contents string, info os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".agent-env-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(info.Mode().Perm()); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			err = f.Chown(int(stat.Uid), int(stat.Gid))
		}
	}
	if err == nil {
		_, err = f.WriteString(contents)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

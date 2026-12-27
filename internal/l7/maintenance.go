package l7

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

// The agent and package manager run in separate processes. Serialize
// removal with starting new L7 policies, including the pending phase.
func LockPackage(removing bool) (func(), error) {
	d, err := os.Open("/run/gfw-agent")
	if !removing && os.IsNotExist(err) {
		return func() {}, nil
	} // standalone agent
	if err != nil {
		return nil, err
	}
	mode := unix.LOCK_SH
	if removing {
		mode = unix.LOCK_EX
	}
	if err = unix.Flock(int(d.Fd()), mode|unix.LOCK_NB); err != nil {
		d.Close()
		return nil, errors.New("Дождитесь завершения операции nDPI")
	}
	return func() { d.Close() }, nil
}

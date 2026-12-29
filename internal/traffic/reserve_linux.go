package traffic

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Reserve backing blocks before publishing any segment references. Sparse
// truncation cannot guarantee space. Unsupported filesystems keep the
// write + fsync path, but ENOSPC and quota errors must reach the caller.
func reserveSegment(f *os.File, size int64) error {
	err := unix.Fallocate(int(f.Fd()), 0, 0, size)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return nil
	}
	return err
}

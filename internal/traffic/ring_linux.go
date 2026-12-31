package traffic

import (
	"net"

	"golang.org/x/sys/unix"
)

// A fresh, fixed-size mapping per connection. Grow/shrink seals protect
// the reader from SIGBUS. The socket transfers ownership of one slot until ACK.
func offerRing(conn *net.UnixConn, size int) ([]byte, func(), error) {
	if size != ringSize && size != dpiRingSize {
		return nil, nil, errRow
	}
	fd, err := unix.MemfdCreate("gfw-vpp", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(fd)
	if err = unix.Ftruncate(fd, int64(size)); err != nil {
		return nil, nil, err
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		return nil, nil, err
	}
	data, err := unix.Mmap(fd, 0, size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	release := func() { unix.Munmap(data) }
	if n, _, e := conn.WriteMsgUnix([]byte{1}, unix.UnixRights(fd), nil); e != nil || n != 1 {
		release()
		return nil, nil, errRow
	}
	return data, release, nil
}

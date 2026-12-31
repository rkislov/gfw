//go:build !linux

package traffic

import "net"

func offerRing(*net.UnixConn, int) ([]byte, func(), error) { return nil, nil, errRow }

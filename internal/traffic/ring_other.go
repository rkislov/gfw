//go:build !linux

package traffic

import "net"

func offerRing(*net.UnixConn) ([]byte, func(), error) { return nil, nil, errRow }

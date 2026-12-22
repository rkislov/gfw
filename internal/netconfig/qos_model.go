package netconfig

import (
	"crypto/sha256"
	"encoding/binary"
)

func qosClassID(iface, id string) uint16 {
	sum := sha256.Sum256([]byte(iface + "/" + id))
	return uint16(binary.BigEndian.Uint16(sum[:2])%65526 + 10)
}

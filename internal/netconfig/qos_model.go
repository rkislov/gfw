package netconfig

import (
	"crypto/sha256"
	"encoding/binary"
)

func qosClassID(iface, id string) uint16 {
	sum := sha256.Sum256([]byte(iface + "/" + id))
	return uint16(binary.BigEndian.Uint16(sum[:2])%65526 + 10)
}

type QueueSample struct {
	Interface string `json:"interface"`
	Handle    string `json:"handle"`
	Name      string `json:"name"`
	Limit     uint64 `json:"limit_bps"`
	Bytes     uint64 `json:"bytes,string"`
	Packets   uint64 `json:"packets,string"`
	Drops     uint64 `json:"drops,string"`
	Backlog   uint64 `json:"backlog"`
}
type QueueReport struct {
	Revision int64         `json:"revision"`
	Sampled  int64         `json:"sampled_ms"`
	Queues   []QueueSample `json:"queues"`
}

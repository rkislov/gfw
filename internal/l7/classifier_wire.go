package l7

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Each worker has one synchronous request in flight. Reuse its ordinary
// packet buffer, but never retain a jumbo allocation after the write.
type classifierBuffer [18 + 2048]byte

func (buf *classifierBuffer) request(id uint64, packet []byte, at int64) []byte {
	n := 18 + len(packet)
	msg := buf[:]
	if n > len(msg) {
		msg = make([]byte, n)
	}
	binary.BigEndian.PutUint64(msg, id)
	binary.BigEndian.PutUint64(msg[8:], uint64(at))
	binary.BigEndian.PutUint16(msg[16:], uint16(len(packet)))
	copy(msg[18:], packet)
	return msg[:n]
}

func classifierReply(line []byte) (Class, error) {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		raw := string(line[:len(line)-1])
		master, rest, ok := strings.Cut(raw, "\t")
		app, category, found := strings.Cut(rest, "\t")
		if ok && found && app != "" && !strings.Contains(category, "\t") && !strings.ContainsAny(raw, "|\r\x00") {
			return Class{master, app, category}, nil
		}
	}
	return Class{}, errors.New("invalid nDPI reply")
}

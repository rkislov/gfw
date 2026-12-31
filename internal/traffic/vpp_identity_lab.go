//go:build gfwidentity

package traffic

import "encoding/hex"

// Version 7 is reserved for the isolated synthetic DNS generator. It carries
// a big-endian tag and sequence in the unused bytes of the IPv4 source slot.
// The marker distinguishes a real all-zero value from an absent identity.
const vppIdentityEnabled = true

type vppIdentity struct {
	value [8]byte
	valid bool
}

func (e *Event) decodeVPPIdentity(raw [12]byte) bool {
	if e.Protocol != 17 || *e.Bytes != 1428 || e.SourcePort != 53 && e.DestinationPort != 53 {
		return raw == [12]byte{}
	}
	if string(raw[8:]) != "GID1" {
		return false
	}
	e.identity = vppIdentity{value: [8]byte(raw[:8]), valid: true}
	return true
}

func (id vppIdentity) present() bool { return id.valid }

func (id vppIdentity) append(dst []byte) []byte {
	if !id.valid {
		return dst
	}
	return hex.AppendEncode(append(dst, '|'), id.value[:])
}

func (id *vppIdentity) parse(text string) bool {
	if len(text) != 16 {
		return false
	}
	for _, c := range []byte(text) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	var value [8]byte
	if _, err := hex.Decode(value[:], []byte(text)); err != nil {
		return false
	}
	*id = vppIdentity{value: value, valid: true}
	return true
}

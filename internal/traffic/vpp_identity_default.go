//go:build !gfwidentity

package traffic

// No extra packet storage, marker parsing or version 7 in normal builds.
const vppIdentityEnabled = false

type vppIdentity struct{}

func (vppIdentity) present() bool              { return false }
func (vppIdentity) append(dst []byte) []byte   { return dst }
func (vppIdentity) parse(string) bool          { return false }
func (*Event) decodeVPPIdentity([12]byte) bool { return false }

// Package journalformat defines the agent state formats accepted for startup and restore.
package journalformat

const Latest = 28
const MaxBytes = 96 << 20

func Supported(version int) bool {
	return version >= 1 && version <= Latest
}

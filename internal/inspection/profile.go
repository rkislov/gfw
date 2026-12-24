// Package inspection defines the stable firewall/Suricata dispatch contract.
package inspection

import "slices"

type Profile struct {
	Signatures string `json:"signatures"`
	Files      string `json:"files"`
}

// IDs are persisted in conntrack labels and determine NFQUEUE numbers.
// Never reorder these entries. Zero is reserved for interface inheritance.
var profiles = []Profile{
	{"off", "off"}, {"alert", "off"}, {"drop", "off"}, {"policy", "off"},
	{"off", "alert"}, {"alert", "alert"}, {"drop", "alert"}, {"policy", "alert"},
	{"off", "drop"}, {"alert", "drop"}, {"drop", "drop"}, {"policy", "drop"},
}

func All() []Profile            { return slices.Clone(profiles) }
func (p Profile) ID() int       { return slices.Index(profiles, p) + 1 }
func (p Profile) Inspect() bool { return p.ID() > 1 }
func (p Profile) Queue() int    { return 43100 + p.ID() }

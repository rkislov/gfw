package inspection

import (
	"net/netip"
	"regexp"
	"strings"
)

const HTTPSPort = 15443

// HTTPS profiles operate on decrypted downloads, independently of NFQUEUE.
type HTTPS struct {
	Signatures string   `json:"signatures"`
	Files      string   `json:"files"`
	Bypass     []string `json:"bypass,omitempty"`
}
type Tuple struct {
	Client netip.AddrPort `json:"client"`
	Local  netip.AddrPort `json:"local"`
}
type Target struct {
	Destination netip.Addr `json:"destination"`
	RuleID      string     `json:"rule_id"`
	Rule        string     `json:"rule"`
	Profile     HTTPS      `json:"profile"`
}

var domain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Domain(h string) bool {
	return len(h) <= 253 && domain.MatchString(h) && !strings.HasSuffix(h, ".localhost") && !strings.HasSuffix(h, ".local")
}
func (p HTTPS) Valid() bool {
	if len(p.Bypass) > 128 || p.Signatures == "off" && p.Files == "off" {
		return false
	}
	for _, v := range []string{p.Signatures, p.Files} {
		if v != "off" && v != "alert" && v != "block" {
			return false
		}
	}
	for _, v := range p.Bypass {
		if !Domain(strings.TrimPrefix(v, "*.")) {
			return false
		}
	}
	return true
}

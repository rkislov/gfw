package dataplane

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CompileVPPHostShadow builds one immutable outbound host policy for comparison.
// It has a separate magic and cannot be loaded as an enforcing GFWL7001 image.
// A miss is inconclusive: only matching groups can propose a verdict.
func CompileVPPHostShadow(b VPPBinding, revision uint64) ([]byte, error) {
	p := b.Policy
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if revision == 0 || b.Side != "wan" || len(b.Rule) == 0 || len(b.Rule) > 63 || !aclID.MatchString(b.Rule) ||
		len(p.Groups) == 0 || len(p.Except) != 0 {
		return nil, fmt.Errorf("VPP L7: для теневой проверки нужна ревизия и исходящее правило с доменными группами без исключений")
	}
	out := binary.BigEndian.AppendUint64([]byte("GFWL7H01"), revision)
	put := func(s string) {
		out = append(out, byte(len(s)))
		out = append(out, s...)
	}
	put(b.Rule)
	actions := map[string]byte{"allow": 1, "log": 2, "drop": 3}
	out = append(out, actions[p.Unknown], byte(len(p.Groups)))
	for i, g := range p.Groups {
		if len(g.HostSuffixes) == 0 || g.SDWAN || g.QoS != 0 || g.Mbps != 0 || actions[g.Action] == 0 ||
			!utf8.ValidString(g.Name) || strings.IndexFunc(g.Name, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("VPP L7: группа %d вне области теневой проверки доменов", i+1)
		}
		out = append(out, actions[g.Action])
		put(g.Name)
		put(g.Apps[0])
		out = append(out, byte(len(g.HostSuffixes)))
		for _, suffix := range g.HostSuffixes {
			put(strings.ToLower(strings.TrimSuffix(suffix, ".")))
		}
	}
	return out, nil
}

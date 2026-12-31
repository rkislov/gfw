package dataplane

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rkislov/gfw/internal/l7"
)

// VPPBinding associates a policy with one ordered ACL rule on one egress leg.
type VPPBinding struct {
	Side   string
	Rule   string
	Policy l7.Policy
}

// L7Image returns an independent copy of the active egress bindings, or nil.
func (p Plan) L7Image() []byte { return slices.Clone(p.l7) }

// CompileVPPL7 produces a complete GFWL7001 image in declaration order.
// Reject unsupported semantics before allocating or returning any image.
func CompileVPPL7(bindings []VPPBinding) ([]byte, error) {
	const magic = "GFWL7001"
	if len(bindings) == 0 || len(bindings) > 128 {
		return nil, fmt.Errorf("VPP L7: требуется от 1 до 128 привязок")
	}
	sides := map[string]byte{"wan": 0, "lan": 1}
	actions := map[string]byte{"allow": 1, "log": 2, "drop": 3}
	seen := make(map[[2]string]bool, len(bindings))
	size := len(magic) + 2
	for i, b := range bindings {
		if _, ok := sides[b.Side]; !ok || len(b.Rule) > 63 || !aclID.MatchString(b.Rule) {
			return nil, fmt.Errorf("VPP L7: проверьте сторону и идентификатор ACL в привязке %d", i+1)
		}
		key := [2]string{b.Side, b.Rule}
		if seen[key] {
			return nil, fmt.Errorf("VPP L7: повторная привязка %s/%s", b.Side, b.Rule)
		}
		seen[key] = true
		p := b.Policy
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("VPP L7 %s/%s: %w", b.Side, b.Rule, err)
		}
		if len(p.Except) != 0 {
			return nil, fmt.Errorf("VPP L7 %s/%s: исключения не поддерживаются", b.Side, b.Rule)
		}
		size += 4 + len(b.Rule)
		for j, g := range p.Groups {
			if len(g.HostSuffixes) != 0 || g.SDWAN || g.QoS != 0 || g.Mbps != 0 || actions[g.Action] == 0 {
				return nil, fmt.Errorf("VPP L7 %s/%s: группа %d использует неподдерживаемые параметры или действие", b.Side, b.Rule, j+1)
			}
			if len(g.Name) > 59 || !utf8.ValidString(g.Name) || strings.IndexFunc(g.Name, unicode.IsControl) >= 0 {
				return nil, fmt.Errorf("VPP L7 %s/%s: имя группы %d должно содержать до 59 байт UTF-8 без управляющих символов", b.Side, b.Rule, j+1)
			}
			// Policy.Validate bounds each list at 256 and each token at 63 bytes.
			size += 6 + len(g.Name)
			for _, names := range [][]string{g.Apps, g.Categories} {
				for _, name := range names {
					size += 1 + len(name)
				}
			}
		}
		if size > 4<<20 {
			return nil, fmt.Errorf("VPP L7: размер политик превышает 4 МиБ")
		}
	}

	image := make([]byte, 0, size)
	image = append(image, magic...)
	image = binary.BigEndian.AppendUint16(image, uint16(len(bindings)))
	putString := func(s string) {
		image = append(image, byte(len(s)))
		image = append(image, s...)
	}
	for _, b := range bindings {
		image = append(image, sides[b.Side], actions[b.Policy.Unknown], byte(len(b.Policy.Groups)))
		putString(b.Rule)
		for _, g := range b.Policy.Groups {
			image = append(image, actions[g.Action])
			putString(g.Name)
			for _, names := range [][]string{g.Apps, g.Categories} {
				image = binary.BigEndian.AppendUint16(image, uint16(len(names)))
				for _, name := range names {
					putString(name)
				}
			}
		}
	}
	return image, nil
}

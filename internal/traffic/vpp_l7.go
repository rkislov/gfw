package traffic

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var vppL7Actions = [...]string{"", "allow", "log", "drop", "except", "error"}

// A frame often carries one decision repeated many times. Keep only a
// validated, owned copy, never a pointer into a slot released by the ACK.
type vppL7Cache struct {
	wire       [128]byte
	app, group string
	ordinal    *uint8
}

func vppLabel(raw []byte, ascii bool) (string, bool) {
	n := bytes.IndexByte(raw, 0)
	if n <= 0 || !utf8.Valid(raw[:n]) {
		return "", false
	}
	for _, v := range raw[n:] {
		if v != 0 {
			return "", false
		}
	}
	label := string(raw[:n])
	for _, r := range label {
		if r == '|' || unicode.IsControl(r) || ascii && r > 127 {
			return "", false
		}
	}
	return label, strings.TrimSpace(label) != ""
}

func (d *vppL7Cache) decode(e *Event, acl byte, wire *[128]byte) error {
	if wire[0] == 0 {
		if *wire != ([128]byte{}) {
			return errRow
		}
		return nil
	}
	// A classifier failure can fail closed without an ACL match. Other
	// decisions require an explicit permit from the egress ACL.
	if acl != 1 && !(acl == 0 && wire[0] == 5 && wire[1] == 0) {
		return errRow
	}
	if *wire != d.wire {
		// Freeze before validating the individual fields.
		d.wire = *wire
		action, ordinal := d.wire[0], d.wire[1]
		if action == 0 || int(action) >= len(vppL7Actions) || ordinal > 32 || d.wire[2] != 0 || d.wire[3] != 0 {
			return errRow
		}
		var ok bool
		if d.app, ok = vppLabel(d.wire[4:68], true); !ok {
			return errRow
		}
		d.group = ""
		if ordinal == 0 {
			if [60]byte(d.wire[68:]) != ([60]byte{}) {
				return errRow
			}
		} else if d.group, ok = vppLabel(d.wire[68:], false); !ok {
			return errRow
		}
		d.ordinal = &ordinal
	}
	e.L7Action, e.L7Ordinal = vppL7Actions[d.wire[0]], d.ordinal
	e.Application, e.Group = d.app, d.group
	if e.L7Action == "drop" || e.L7Action == "error" {
		e.Action = "drop"
	}
	return nil
}

// Keep the Linux packet positions in flow_id. Application and group remain
// at 3 and 5, trace/time/ticket/queue at 7..10. Only a native decision adds
// fields 11 and 12. The stored action column is always the final verdict.
func (e *Event) appendVPPFlow(dst []byte) []byte {
	dst = append(dst, "||"...)
	dst = append(dst, e.Application...)
	dst = append(dst, "||"...)
	dst = append(dst, e.Group...)
	dst = append(dst, "||"...)
	dst = append(dst, e.Trace...)
	dst = append(dst, "|0|"...)
	if e.Ticket != 0 {
		dst = strconv.AppendUint(dst, uint64(e.Ticket), 10)
	}
	dst = append(dst, "||"...)
	dst = append(dst, e.L7Action...)
	dst = append(dst, '|')
	if !vppIdentityEnabled || e.L7Ordinal != nil {
		dst = strconv.AppendUint(dst, uint64(*e.L7Ordinal), 10)
	}
	return e.identity.append(dst)
}

func (e *Event) unpackVPPFlow(v []string) {
	ordinal, err := strconv.ParseUint(v[11], 10, 8)
	if err != nil || ordinal > 32 || v[2] == "" || (ordinal == 0) != (v[4] == "") {
		return
	}
	for _, action := range vppL7Actions[1:] {
		if v[10] == action {
			n := uint8(ordinal)
			e.FlowID, e.Application, e.Group = v[0], v[2], v[4]
			e.L7Action, e.L7Ordinal = action, &n
			return
		}
	}
}

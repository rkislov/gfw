package shadowips

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

// GFUD uses local bit positions scoped to one immutable index. Resolve every
// writer before compiling a reader, even if it occurs first in policy order.
type FlowInventory struct {
	WebInventory
	Bits    int `json:"bits"`
	Setters int `json:"setters"`
	Readers int `json:"readers"`
}

type flowProgram struct {
	bits             map[string]byte
	setters, readers int
}

var bitOp = regexp.MustCompile(`(?:;|\()[ \t]*flowbits[ \t]*:[ \t]*([a-z]+)[ \t]*,[ \t]*([A-Za-z0-9._-]{1,128})[ \t]*;`)
var cookieTail = regexp.MustCompile(`^http\.cookie;[ \t]*content:"([a-zA-Z0-9./=_-]{1,128})";[ \t]*nocase;`)
var denyHostTail = regexp.MustCompile(`^http\.host;[ \t]*content:!"([.a-z0-9-]{1,128})";[ \t]*endswith;`)

func bitRequest(line string, bit byte) (uint32, []byte) {
	m := bitOp.FindStringSubmatchIndex(line)
	if m == nil || line[m[2]:m[3]] != "set" || strings.Count(line, "flowbits") != 1 || !strings.HasSuffix(strings.TrimSpace(line[:m[0]]), "flow:established,to_server") {
		return 0, nil
	}
	tail := strings.TrimSpace(line[m[1]:])
	if !strings.HasPrefix(tail, "http.uri;") && !strings.HasPrefix(tail, "http.method;") {
		return 0, nil
	}
	var kind byte
	var needle string
	for i, re := range []*regexp.Regexp{denyHostTail, cookieTail} {
		key := []string{"http.host;", "http.cookie;"}[i]
		if k := strings.Index(tail, key); k >= 0 {
			if kind != 0 || !strings.HasSuffix(strings.TrimSpace(tail[:k]), ";") {
				return 0, nil
			}
			clause := re.FindStringSubmatch(tail[k:])
			if clause == nil {
				return 0, nil
			}
			kind, needle = byte(i+1), clause[1]
			tail = tail[:k] + tail[k+len(clause[0]):]
			// Removing a sticky buffer may not rebind its modifiers to the URI.
			for _, token := range strings.Split(tail[k:], ";") {
				key, _, _ := strings.Cut(strings.TrimSpace(token), ":")
				switch key {
				case "classtype", "metadata", "reference", "sid", "rev", "target", ")":
				default:
					return 0, nil
				}
			}
		}
	}
	sid, rec := uriLiteral(line[:m[0]+1] + tail)
	if sid == 0 {
		return 0, nil
	}
	rec[5] |= 16
	rec = append(rec, bit, kind, byte(len(needle)))
	return sid, append(rec, needle...)
}

var statusHeader = regexp.MustCompile(`^alert[ \t]+http[ \t]+(\$EXTERNAL_NET|\$HOME_NET|\$HTTP_SERVERS|\[\$HOME_NET,\$HTTP_SERVERS\])[ \t]+any[ \t]+->[ \t]+(\$HOME_NET|\$EXTERNAL_NET|any)[ \t]+any[ \t]*\((.*)\)$`)
var statusBody = regexp.MustCompile(`^msg:[ \t]*"[^";\\]+";[ \t]*flow:established,to_client;[ \t]*flowbits:isset,[A-Za-z0-9._-]+;[ \t]*http\.stat_code;[ \t]*content:"([2-5][0-9]{2})";[ \t]*(?:file\.data;[ \t]*content:"([ a-zA-Z0-9._()/=-]{1,128})";[ \t]*(nocase;)?[ \t]*(?:fast_pattern;)?[ \t]*)?(.*)$`)

func bitResponse(line string, bit byte) (uint32, []byte) {
	h := statusHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	var scope byte
	switch {
	case h[1] == "$EXTERNAL_NET" && h[2] == "$HOME_NET":
		scope = 1
	case h[1] != "$EXTERNAL_NET" && h[2] == "$EXTERNAL_NET":
		scope = 2
	case h[1] != "$EXTERNAL_NET" && h[2] == "any":
		scope = 3
	default:
		return 0, nil
	}
	m := statusBody.FindStringSubmatch(strings.TrimSpace(h[3]))
	if m == nil {
		return 0, nil
	}
	var sid uint32
	seen := map[string]bool{}
	rest := strings.TrimSpace(m[4])
	for rest != "" {
		token, next, ok := strings.Cut(rest, ";")
		if !ok {
			return 0, nil
		}
		rest = strings.TrimSpace(next)
		k, v, _ := strings.Cut(token, ":")
		v = strings.TrimSpace(v)
		if seen[k] && k != "reference" {
			return 0, nil
		}
		seen[k] = true
		switch k {
		case "sid", "rev":
			n, ok := positive(v, 32)
			if !ok {
				return 0, nil
			}
			if k == "sid" {
				sid = uint32(n)
			}
		case "metadata", "classtype", "reference":
			if v == "" || strings.ContainsAny(v, "\"\\") {
				return 0, nil
			}
		default:
			return 0, nil
		}
	}
	if sid == 0 || !seen["rev"] {
		return 0, nil
	}
	status, _ := positive(m[1], 16)
	rec := binary.BigEndian.AppendUint32([]byte{scope}, sid)
	rec = binary.BigEndian.AppendUint16(append(rec, 33, bit), uint16(status))
	var fold byte
	if m[3] != "" {
		fold = 1
	}
	return sid, append(append(rec, fold, byte(len(m[2]))), m[2]...)
}

func (p *flowProgram) record(line string) (uint32, []byte) {
	m := bitOp.FindStringSubmatch(line)
	if m == nil {
		return 0, nil
	}
	bit, ok := p.bits[m[2]]
	if !ok {
		return 0, nil
	}
	switch m[1] {
	case "set":
		sid, rec := bitRequest(line, bit)
		if sid != 0 {
			p.setters++
		}
		return sid, rec
	case "isset":
		if p.readers < 64 {
			sid, rec := bitResponse(line, bit)
			if sid != 0 {
				p.readers++
			}
			return sid, rec
		}
	}
	return 0, nil
}

func FlowCandidates(src io.Reader, home netip.Prefix) ([]byte, FlowInventory, error) {
	if src == nil {
		return nil, FlowInventory{}, errors.New("missing policy")
	}
	data, err := io.ReadAll(io.LimitReader(src, (128<<20)+1))
	if err != nil {
		return nil, FlowInventory{}, err
	}
	if len(data) > 128<<20 {
		return nil, FlowInventory{}, errors.New("oversized flow policy")
	}
	p := &flowProgram{bits: map[string]byte{}}
	blocked := map[string]bool{}
	var keys []string
	scan := bufio.NewScanner(bytes.NewReader(data))
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if strings.HasPrefix(line, "#") || !strings.Contains(strings.ToLower(line), "flowbits") {
			continue
		}
		// Reject a dependency as a whole if an unrepresented mutation could
		// change its result. Noalert and unrelated conditions are never dropped.
		_, options, has := strings.Cut(line, "(")
		if !has {
			continue
		}
		for _, opt := range strings.Split(options, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(opt), ":")
			if !strings.EqualFold(strings.TrimSpace(k), "flowbits") {
				continue
			}
			op, key, _ := strings.Cut(v, ",")
			key = strings.TrimSpace(key)
			switch strings.TrimSpace(op) {
			case "isset", "isnotset", "noalert":
				continue
			case "set":
				if sid, _ := bitRequest(line, 0); sid != 0 {
					keys = append(keys, key)
					continue
				}
			}
			for _, id := range strings.FieldsFunc(key, func(r rune) bool { return r == '|' || r == '&' || r == ',' }) {
				blocked[strings.TrimSpace(id)] = true
			}
		}
	}
	if err := scan.Err(); err != nil {
		return nil, FlowInventory{}, err
	}
	for _, key := range keys {
		if _, ok := p.bits[key]; !blocked[key] && !ok && len(p.bits) < 64 {
			p.bits[key] = byte(len(p.bits))
		}
	}
	b, r, err := webCandidates(bytes.NewReader(data), home, true, p)
	return b, FlowInventory{r, len(p.bits), p.setters, p.readers}, err
}

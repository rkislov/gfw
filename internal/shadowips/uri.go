package shadowips

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The lab defines HTTP_SERVERS as HOME_NET and EXTERNAL_NET as its complement.
// No implicit widening of a user-defined address or port group.
var uriHeader = regexp.MustCompile(`^alert[ \t]+http[ \t]+((?:\$EXTERNAL_NET|any)[ \t]+any[ \t]+->[ \t]+(?:\$HTTP_SERVERS|\$HOME_NET|\[\$HOME_NET,\$HTTP_SERVERS\])|(?:\$HOME_NET|\$HTTP_SERVERS)[ \t]+any[ \t]+->[ \t]+\$EXTERNAL_NET|(?:\$EXTERNAL_NET|\$HOME_NET|\$HTTP_SERVERS|\[\$HOME_NET,\$HTTP_SERVERS\])[ \t]+any[ \t]+->[ \t]+any)[ \t]+any[ \t]*\((.*)\)$`)

type URIInventory struct {
	Active      int `json:"active"`
	HTTP        int `json:"http"`
	Hosts       int `json:"hosts"`
	URIs        int `json:"uris"`
	Unsupported int `json:"unsupported"`
}

type uriPart struct {
	text     string
	nocase   bool
	distance int
}

// Bit 7 announces a GFUA extension after all terms and the optional
// header mask. Only the length predicate adds a big-endian uint16.
const (
	rawRequestLine byte = 1 << iota
	uriLonger
	externalToAny
)

// GFUB reserves bits 6 and 7 of the term count. A local client
// with any destination also covers traffic between local addresses.
const uriHomeAny byte = 64
const uriProgram byte = 128

func uriVersion(version byte, rec []byte) byte {
	if version == 'B' || rec[5]&(uriHomeAny|uriProgram) != 0 {
		return 'B'
	}
	flags := rec[0]
	if flags&128 != 0 {
		return 'A'
	}
	if version == '8' && flags > 2 {
		return '9'
	}
	return version
}

// GFU9 preserves the GFU8 Host positions. Its first record byte holds
// scope (bits 0-1), method (2-3), startswith (4) and endswith (5).
// Keep GFU8 for policies that don't use any new constraints.
func URICandidates(src io.Reader, home netip.Prefix) ([]byte, URIInventory, error) {
	image, r, err := webCandidates(src, home, false, nil)
	return image, r.URIInventory, err
}

func webCandidates(src io.Reader, home netip.Prefix, raw bool, flow *flowProgram) ([]byte, WebInventory, error) {
	var count, streams, readers int
	version := byte('8')
	image, r, err := hostCandidates(src, home, "http", "GFU8", func(line string) (uint32, []byte) {
		if raw && strings.HasPrefix(line, "alert") {
			if sid, rec := webStreamLiteral(line); sid != 0 {
				streams++
				return sid, rec
			}
		}
		if flow != nil && strings.Contains(line, "flowbits") {
			sid, rec := flow.record(line)
			if sid != 0 && rec[5] != 33 {
				count++
			}
			if sid != 0 {
				return sid, rec
			}
		}
		if sid, _ := httpLiteral(line); sid != 0 {
			return sid, binary.BigEndian.AppendUint32([]byte{0}, sid)
		}
		sid, b := uriLiteral(line)
		if sid != 0 {
			count++
			version = uriVersion(version, b)
		}
		return sid, b
	})
	if err == nil && count == 0 {
		return nil, WebInventory{}, errors.New("no HTTP URI candidates")
	}
	if err == nil {
		image[3] = version
		if streams > 0 {
			image[3] = 'C'
			binary.BigEndian.PutUint16(image[18:], uint16(streams))
		}
		if flow != nil && flow.setters > 0 {
			image[3] = 'D'
			image[17] = byte(flow.readers)
			readers = flow.readers
		}
	}
	return image, WebInventory{URIInventory{r.Active, r.Protocol, r.Indexed - count - streams - readers, count, r.Unsupported}, streams}, err
}

// On printable origin-form URIs a chain of literals separated by .+ or .*
// is an ordered sequence with minimum gaps. The earliest match of each
// literal leaves the largest remaining suffix. Whitespace is a separate
// terminal pair: the gap must be made entirely of spaces.
func uriGap(v string) ([]uriPart, bool) {
	if len(v) < 7 || !strings.HasPrefix(v, `"/`) {
		return nil, false
	}
	expr, mod, found := strings.Cut(v[2:], "/")
	if !found || (mod != `"` && mod != `i"`) {
		return nil, false
	}
	fold := mod == `i"`
	if a, b, ok := strings.Cut(expr, `\s+`); ok {
		left, l := uriPCREText(a)
		right, r := uriPCREText(b)
		if !l || !r {
			return nil, false
		}
		return []uriPart{{left, fold, -1}, {right, fold, 65534}}, true
	}
	// The first literal cannot contain a slash. A leading .+ is therefore
	// satisfied by at least the initial slash on every supported request.
	if strings.HasPrefix(expr, ".+") || strings.HasPrefix(expr, ".*") {
		expr = expr[2:]
	}
	var parts []uriPart
	gap, begin := -1, 0
	for i := 0; i <= len(expr); i++ {
		if i < len(expr) {
			if expr[i] == '\\' {
				if i+1 == len(expr) {
					return nil, false
				}
				i++
				continue
			}
			if expr[i] != '.' {
				continue
			}
			if i+1 == len(expr) || (expr[i+1] != '+' && expr[i+1] != '*') {
				return nil, false
			}
		}
		text, ok := uriPCREText(expr[begin:i])
		if !ok || len(parts) >= 7 {
			return nil, false
		}
		parts = append(parts, uriPart{text, fold, gap})
		if i == len(expr) {
			break
		}
		gap = 0
		if expr[i+1] == '+' {
			gap = 1
		}
		i++
		begin = i + 1
	}
	if len(parts) < 2 {
		return nil, false
	}
	return parts, true
}

func uriPCREText(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
			if i >= len(s) || !strings.ContainsRune("().?[]", rune(s[i])) {
				return "", false
			}
			c = s[i]
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '=':
		default:
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), b.Len() > 0 && b.Len() <= 255
}

// Decode content byte groups before calculating lengths, anchors and
// distances. Keep the same printable alphabet as the native index reader.
func uriContent(text string) (string, bool) {
	if strings.Contains(text, "|") {
		var b strings.Builder
		for {
			prefix, tail, found := strings.Cut(text, "|")
			b.WriteString(prefix)
			if !found {
				break
			}
			group, rest, closed := strings.Cut(tail, "|")
			if !closed || len(group) == 0 {
				return "", false
			}
			for _, pair := range strings.Split(group, " ") {
				if len(pair) != 2 {
					return "", false
				}
				var dst [1]byte
				if _, err := hex.Decode(dst[:], []byte(pair)); err != nil {
					return "", false
				}
				b.WriteByte(dst[0])
			}
			text = rest
		}
		text = b.String()
	}
	if len(text) == 0 || len(text) > 255 || strings.ContainsAny(text, "|%+#\\\"") {
		return "", false
	}
	for _, c := range text {
		if c < 33 || c > 126 {
			return "", false
		}
	}
	return text, true
}

func uriLiteral(line string) (uint32, []byte) {
	h := uriHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	scope := byte(1)
	var extension byte
	var longer uint16
	var condition uriCondition
	if strings.HasPrefix(h[1], "$HOME_NET") || strings.HasPrefix(h[1], "$HTTP_SERVERS") || strings.HasPrefix(h[1], "[") {
		scope = 2
	} else if strings.HasPrefix(h[1], "any") {
		scope = 3 // any client, HOME_NET server (includes a local client)
	} else if strings.HasSuffix(h[1], "any") {
		extension |= externalToAny
	}
	var method byte
	var methodNoCase bool
	var parts []uriPart
	var sid uint32
	seen := map[string]bool{}
	options, absent, ok := headerAbsence(h[2])
	if !ok {
		return 0, nil
	}
	rest := strings.TrimSpace(options)
	for rest != "" {
		token, tail, end := strings.Cut(rest, ";")
		if !end {
			return 0, nil
		}
		rest = strings.TrimSpace(tail)
		k, v, has := strings.Cut(strings.TrimSpace(token), ":")
		v = strings.TrimSpace(v)
		if seen[k] && k != "reference" && k != "content" && k != "nocase" && k != "distance" {
			return 0, nil
		}
		switch k {
		case "msg", "content":
			if len(v) < 3 || v[0] != '"' || v[len(v)-1] != '"' || strings.ContainsAny(v[1:len(v)-1], "\\\"\x00\r\n") {
				return 0, nil
			}
			if k == "content" {
				text := v[1 : len(v)-1]
				if seen["http.method"] && !seen["http.uri"] {
					if method != 0 {
						return 0, nil
					}
					// These are the only canonical request methods consumed
					// by this projection. Never turn a substring into a verb.
					switch text {
					case "GET":
						method = 4
					case "HEAD":
						method = 8
					case "POST":
						method = 12
					default:
						return 0, nil
					}
					break
				}
				if seen["endswith"] {
					return 0, nil
				}
				text, ok = uriContent(text)
				if !ok || seen["pcre"] || (!seen["http.uri"] && !seen["http.request_line"]) || len(parts) >= 8 {
					return 0, nil
				}
				parts = append(parts, uriPart{text: text, distance: -1})
			}
		case "flow":
			if v != "established,to_server" || seen["http.uri"] {
				return 0, nil
			}
		case "http.method":
			if has || !seen["flow"] || seen["http.uri"] || seen["http.request_line"] {
				return 0, nil
			}
		case "http.request_line":
			if has || !seen["flow"] || seen["http.uri"] || seen["http.method"] || absent != 0 {
				return 0, nil
			}
			extension |= rawRequestLine
		case "bsize":
			n, valid := positive(strings.TrimPrefix(v, ">"), 16)
			if !seen["http.uri"] || len(parts) != 0 || !strings.HasPrefix(v, ">") || !valid || n >= 8192 {
				return 0, nil
			}
			extension |= uriLonger
			longer = uint16(n)
		case "http.uri":
			if has || !seen["flow"] || seen["http.request_line"] || seen["http.method"] && method == 0 {
				return 0, nil
			}
		case "startswith", "endswith":
			if has || seen["pcre"] || seen["http.request_line"] || len(parts) == 0 {
				return 0, nil
			}
			if k == "startswith" {
				if len(parts) != 1 || parts[0].text[0] != '/' {
					return 0, nil
				}
				// A fixed path prefix cannot contain segments removed
				// by URI normalization. An unanchored term can be in a query.
				path, _, _ := strings.Cut(parts[0].text, "?")
				if strings.Contains(path, "/./") || strings.Contains(path, "/../") {
					return 0, nil
				}
				scope |= 16
			} else {
				scope |= 32
			}
		case "within":
			n, valid := positive(v, 16)
			if !valid || n > 8192 || seen["pcre"] || len(parts) != 2 || parts[1].distance < 0 || int(n) < len(parts[1].text) {
				return 0, nil
			}
			condition.within = uint16(n)
		case "pcre":
			if !seen["http.uri"] || len(parts) == 0 {
				return 0, nil
			}
			if pattern := uriSuffix(v); pattern != "" {
				if !condition.exclusions(&rest) {
					return 0, nil
				}
				condition.pattern = pattern
				break
			}
			if seen["endswith"] || len(parts) > 6 {
				return 0, nil
			}
			gap, ok := uriGap(v)
			if !ok || len(parts)+len(gap) > 8 {
				return 0, nil
			}
			parts = append(parts, gap...)
		case "nocase", "fast_pattern":
			if !seen["http.uri"] && method != 0 && k == "nocase" && !has && !methodNoCase {
				methodNoCase = true
				break
			}
			if seen["pcre"] || has || len(parts) == 0 {
				return 0, nil
			}
			if k == "nocase" {
				p := &parts[len(parts)-1]
				if p.nocase {
					return 0, nil
				}
				p.nocase = true
			}
		case "distance":
			d, err := strconv.ParseUint(v, 10, 16)
			if seen["pcre"] || len(parts) < 2 || err != nil || d > 8192 || strconv.FormatUint(d, 10) != v || parts[len(parts)-1].distance >= 0 {
				return 0, nil
			}
			parts[len(parts)-1].distance = int(d)
		case "sid", "rev":
			n, ok := positive(v, 32)
			if !ok {
				return 0, nil
			}
			if k == "sid" {
				sid = uint32(n)
			}
		case "reference", "metadata", "classtype":
			if v == "" || strings.ContainsAny(v, "\"\\") {
				return 0, nil
			}
		case "target":
			if v != "src_ip" && v != "dest_ip" {
				return 0, nil
			}
		default:
			return 0, nil
		}
		seen[k] = true
	}
	if !seen["msg"] || !seen["rev"] || sid == 0 || len(parts) == 0 {
		return 0, nil
	}
	rec := binary.BigEndian.AppendUint32([]byte{scope | method}, sid)
	rec = append(rec, byte(len(parts)))
	if scope&3 == 2 && strings.HasSuffix(h[1], "any") {
		rec[5] |= uriHomeAny
	}
	for _, p := range parts {
		flags := byte(0)
		if p.nocase {
			flags = 1
		}
		rec = append(rec, byte(len(p.text)), flags)
		// 0 is an absolute search. 1 means distance:0.
		rec = binary.BigEndian.AppendUint16(rec, uint16(p.distance+1))
		rec = append(rec, p.text...)
	}
	if absent != 0 {
		rec[0] |= 64
		rec = append(rec, absent)
	}
	if extension != 0 {
		rec[0] |= 128
		rec = append(rec, extension)
		if longer != 0 {
			rec = binary.BigEndian.AppendUint16(rec, longer)
		}
	}
	if condition.within != 0 && (condition.pattern == "" || len(parts) != 2 || !seen["endswith"]) {
		return 0, nil
	}
	if condition.pattern != "" {
		rec = condition.appendTo(rec, sid)
		if rec == nil {
			return 0, nil
		}
	}
	return sid, rec
}

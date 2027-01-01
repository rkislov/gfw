package shadowips

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The lab defines HTTP_SERVERS as HOME_NET and EXTERNAL_NET as its complement.
// No implicit widening of a user-defined address or port group.
var uriHeader = regexp.MustCompile(`^alert[ \t]+http[ \t]+(\$EXTERNAL_NET[ \t]+any[ \t]+->[ \t]+\$HTTP_SERVERS|\$HOME_NET[ \t]+any[ \t]+->[ \t]+\$EXTERNAL_NET)[ \t]+any[ \t]*\((.*)\)$`)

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

// GFU8 carries Host SID positions so a combined hit retains the original
// policy order. Host predicates themselves remain in the GFH8 index.
func URICandidates(src io.Reader, home netip.Prefix) ([]byte, URIInventory, error) {
	var count int
	image, r, err := hostCandidates(src, home, "http", "GFU8", func(line string) (uint32, []byte) {
		if sid, _ := httpLiteral(line); sid != 0 {
			return sid, binary.BigEndian.AppendUint32([]byte{0}, sid)
		}
		sid, b := uriLiteral(line)
		if sid != 0 {
			count++
		}
		return sid, b
	})
	if err == nil && count == 0 {
		return nil, URIInventory{}, errors.New("no HTTP URI candidates")
	}
	return image, URIInventory{r.Active, r.Protocol, r.Indexed - count, count, r.Unsupported}, err
}

func uriLiteral(line string) (uint32, []byte) {
	h := uriHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	scope := byte(1)
	if strings.HasPrefix(h[1], "$HOME_NET") {
		scope = 2
	}
	var parts []uriPart
	var sid uint32
	seen := map[string]bool{}
	rest := strings.TrimSpace(h[2])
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
				if !seen["http.uri"] || len(parts) >= 8 || len(text) > 255 || strings.ContainsAny(text, "|%+#") {
					return 0, nil
				}
				for _, c := range text {
					if c < 33 || c > 126 {
						return 0, nil
					}
				}
				parts = append(parts, uriPart{text: text, distance: -1})
			}
		case "flow":
			if v != "established,to_server" || seen["http.uri"] {
				return 0, nil
			}
		case "http.uri":
			if has || !seen["flow"] {
				return 0, nil
			}
		case "nocase", "fast_pattern":
			if has || len(parts) == 0 {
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
			if len(parts) < 2 || err != nil || d > 8192 || strconv.FormatUint(d, 10) != v || parts[len(parts)-1].distance >= 0 {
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
	rec := binary.BigEndian.AppendUint32([]byte{scope}, sid)
	rec = append(rec, byte(len(parts)))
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
	return sid, rec
}

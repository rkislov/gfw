package shadowips

import (
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
)

// WebInventory distinguishes raw TCP signatures from application buffers.
// Only use this projection with the inline lab's fixed HTTP_PORTS [80,8080].
type WebInventory struct {
	URIInventory
	Stream int `json:"stream"`
}

// WebCandidates interleaves raw stream records at their original policy
// positions. Keep the existing URI projection for matching older Feed images.
func WebCandidates(src io.Reader, home netip.Prefix) ([]byte, WebInventory, error) {
	return webCandidates(src, home, true, nil)
}

const streamRecord = 32 // an invalid URI term count before GFUC

func webStreamLiteral(line string) (uint32, []byte) {
	header, opts, ok := strings.Cut(line, "(")
	if !ok || !strings.HasSuffix(opts, ")") {
		return 0, nil
	}
	f := strings.Fields(header)
	if len(f) != 7 || f[0] != "alert" || f[1] != "tcp" || f[3] != "any" || f[4] != "->" || f[6] != "$HTTP_PORTS" {
		return 0, nil
	}
	var scope byte
	home := f[5] == "$HOME_NET" || f[5] == "$HTTP_SERVERS"
	switch {
	case f[2] == "$EXTERNAL_NET" && home:
		scope = 1
	case f[2] == "$HOME_NET" && f[5] == "$EXTERNAL_NET":
		scope = 2
	case f[2] == "any" && home:
		scope = 3
	default:
		return 0, nil
	}
	opts = strings.TrimSpace(strings.TrimSuffix(opts, ")"))
	var sid uint32
	var word string
	var fold byte
	seen := map[string]bool{}
	for opts != "" {
		token, rest, terminated := strings.Cut(opts, ";")
		if !terminated {
			return 0, nil
		}
		opts = strings.TrimSpace(rest)
		k, v, has := strings.Cut(strings.TrimSpace(token), ":")
		v = strings.TrimSpace(v)
		if seen[k] && k != "reference" {
			return 0, nil
		}
		switch k {
		case "flow":
			if v != "established,to_server" {
				return 0, nil
			}
		case "msg", "content":
			if len(v) < 3 || v[0] != '"' || v[len(v)-1] != '"' || strings.ContainsAny(v[1:len(v)-1], "\\\"\x00\r\n") {
				return 0, nil
			}
			if k == "content" {
				word = v[1 : len(v)-1]
				if !seen["flow"] || len(word) > 255 {
					return 0, nil
				}
				for _, b := range []byte(word) {
					if b < 32 || b > 126 || b == '|' {
						return 0, nil
					}
				}
			}
		case "nocase":
			if has || word == "" {
				return 0, nil
			}
			fold = 1
		case "sid", "rev":
			val, ok := positive(v, 32)
			if !ok {
				return 0, nil
			}
			if k == "sid" {
				sid = uint32(val)
			}
		case "reference", "metadata", "classtype":
			if v == "" || strings.ContainsAny(v, "\"\\") {
				return 0, nil
			}
		default:
			return 0, nil
		}
		seen[k] = true
	}
	if !seen["msg"] || !seen["rev"] || word == "" || sid == 0 {
		return 0, nil
	}
	record := binary.BigEndian.AppendUint32([]byte{scope}, sid)
	record = append(record, streamRecord, byte(len(word)), fold)
	return sid, append(record, word...)
}

package l7

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

func dnsHost(value string) string {
	value = strings.TrimSuffix(value, ".")
	if len(value) > 253 || !strings.Contains(value, ".") || strings.Trim(value, "0123456789.") == "" {
		return ""
	}
	for s := range strings.SplitSeq(value, ".") {
		if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return ""
		}
		for i := range len(s) {
			b := s[i]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(value)
}

// A domain group uses the app name as a journal label only.
func ValidHosts(hosts, apps, categories []string) bool {
	if len(hosts) == 0 {
		return true
	}
	if len(hosts) > 64 || len(apps) != 1 || len(categories) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range hosts {
		key := dnsHost(v)
		if key == "" || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

const maxHello = 16 << 10

// Only examine the beginning of a client TCP stream. Never scan arbitrary
// payloads for domain strings. The second return value requests more bytes.
func visibleHost(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", true
	}
	if b[0] == 22 {
		if len(b) < 5 {
			return "", true
		}
		n := int(binary.BigEndian.Uint16(b[3:])) + 5
		if b[1] != 3 || n > maxHello {
			return "", false
		}
		if len(b) < n {
			return "", true
		}
		return helloHost(b[5:n]), false
	}
	method, _, space := bytes.Cut(b, []byte(" "))
	if !space && len(method) > 16 {
		return "", false
	}
	for _, v := range method {
		if v < 'A' || v > 'Z' {
			return "", false
		}
	}
	if len(method) == 0 {
		return "", false
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return "", len(b) < maxHello
	}
	request, headers, _ := bytes.Cut(b[:end], []byte("\r\n"))
	_, rest, _ := bytes.Cut(request, []byte(" "))
	path, version, ok := bytes.Cut(rest, []byte(" "))
	if !ok || bytes.ContainsRune(version, ' ') || !bytes.HasPrefix(version, []byte("HTTP/1.")) || !bytes.HasPrefix(path, []byte("/")) {
		return "", false
	}
	host := ""
	for line := range bytes.SplitSeq(headers, []byte("\r\n")) {
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(bytes.TrimSpace(k)) != len(k) {
			return "", false
		}
		if !bytes.EqualFold(k, []byte("host")) {
			continue
		}
		if host != "" {
			return "", false
		}
		h, port, hasPort := strings.Cut(string(bytes.Trim(v, " \t")), ":")
		if hasPort {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return "", false
			}
		}
		host = dnsHost(h)
		if host == "" {
			return "", false
		}
	}
	return host, false
}

// Parse only lengths and extensions of a visible TLS ClientHello. An ECH
// outer name is not evidence of the requested service.
func helloHost(b cryptobyte.String) string {
	var hello, skip, exts cryptobyte.String
	var kind uint8
	if !b.ReadUint8(&kind) || kind != 1 || !b.ReadUint24LengthPrefixed(&hello) || !b.Empty() ||
		!hello.Skip(34) || !hello.ReadUint8LengthPrefixed(&skip) ||
		!hello.ReadUint16LengthPrefixed(&skip) || !hello.ReadUint8LengthPrefixed(&skip) ||
		!hello.ReadUint16LengthPrefixed(&exts) || !hello.Empty() {
		return ""
	}
	host := ""
	for !exts.Empty() {
		var typ uint16
		var data, names, name cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) || typ == 0xfe0d {
			return ""
		}
		if typ != 0 {
			continue
		}
		var kind uint8
		if host != "" || !data.ReadUint16LengthPrefixed(&names) || !data.Empty() || !names.ReadUint8(&kind) || kind != 0 || !names.ReadUint16LengthPrefixed(&name) || !names.Empty() {
			return ""
		}
		host = dnsHost(string(name))
		if host == "" {
			return ""
		}
	}
	return host
}

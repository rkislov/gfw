package shadowips

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/feed"
)

// DNSInventory is an explicit shadow-only projection. Never authorize a
// ruleset switch on the basis of extracted fast patterns.
type DNSInventory struct {
	Active      int `json:"active"`
	DNS         int `json:"dns"`
	Indexed     int `json:"indexed"`
	Unsupported int `json:"unsupported"`
}

var dnsHeader = regexp.MustCompile(`^alert[ \t]+dns[ \t]+\$HOME_NET[ \t]+any[ \t]+->[ \t]+(any|\$EXTERNAL_NET)[ \t]+any[ \t]*\((.*)\)$`)

// TLSInventory counts the independent SNI projection of the same snapshot.
// EXTERNAL_NET is exactly the complement of the supplied IPv4 HOME_NET.
type TLSInventory struct {
	Active      int `json:"active"`
	TLS         int `json:"tls"`
	Indexed     int `json:"indexed"`
	Unsupported int `json:"unsupported"`
}

var tlsHeader = regexp.MustCompile(`^alert[ \t]+tls[ \t]+\$HOME_NET[ \t]+any[ \t]+->[ \t]+(\$EXTERNAL_NET|any)[ \t]+any[ \t]*\((.*)\)$`)

// HTTPInventory is restricted to the normalized http.host buffer. A rule
// indexed here is not evidence of coverage for every HTTP transaction.
type HTTPInventory struct {
	Active      int `json:"active"`
	HTTP        int `json:"http"`
	Indexed     int `json:"indexed"`
	Unsupported int `json:"unsupported"`
}

var httpHeader = regexp.MustCompile(`^alert[ \t]+http[ \t]+\$HOME_NET[ \t]+any[ \t]+->[ \t]+(\$EXTERNAL_NET|any)[ \t]+any[ \t]*\((.*)\)$`)

func positive(s string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil && n > 0 && s[0] != '0'
}

// DNS uses one positive MPM anchor. Independent negative contents are
// checked only on an anchor hit and never change the order of SID output.
func dnsLiteral(line string) (uint32, []byte) {
	h := dnsHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	var flags byte
	if h[1] == "$EXTERNAL_NET" {
		flags = 16
	}
	return nameWithExclusions(h[2], "dns.query", flags)
}

func nameWithExclusions(options, buffer string, flags byte) (uint32, []byte) {
	if !strings.Contains(options, "content:!") {
		return hostLiteral(options, buffer, flags)
	}
	// Leave the ordinary options to the same strict single-buffer parser.
	// The negative terms may occur only together after the positive content.
	var base strings.Builder
	var extra []byte
	var count, at int
	closed, positiveSeen := false, false
	for rest := strings.TrimSpace(options); rest != ""; {
		token, tail, end := strings.Cut(rest, ";")
		if !end {
			return 0, nil
		}
		rest = strings.TrimSpace(tail)
		token = strings.TrimSpace(token)
		k, v, has := strings.Cut(token, ":")
		if k == "content" && strings.HasPrefix(v, `!"`) {
			if !positiveSeen || closed || count >= 4 || len(v) < 4 || v[len(v)-1] != '"' {
				return 0, nil
			}
			literal := v[2 : len(v)-1]
			if len(literal) > 253 || (buffer == "http.host" && strings.ToLower(literal) != literal) || !hostPattern.MatchString(literal) || strings.Contains(literal, "..") {
				return 0, nil
			}
			at = len(extra)
			extra = append(extra, byte(len(literal)), 0, 0)
			extra = append(extra, literal...)
			count++
			continue
		}
		if count > 0 {
			if closed && (k == "content" || k == "nocase" || k == "endswith" || k == "depth") {
				return 0, nil
			}
			switch k {
			case "nocase", "endswith":
				if k == "nocase" && buffer == "http.host" {
					return 0, nil
				}
				bit := byte(1)
				if k == "endswith" {
					bit = 8
				}
				// depth equal to the literal length forces position zero.
				// Combined with endswith this excludes just the whole Host.
				exactHost := buffer == "http.host" && extra[at+2] == extra[at]
				if has || extra[at+1]&bit != 0 || (bit == 8 && extra[at+2] != 0 && !exactHost) {
					return 0, nil
				}
				extra[at+1] |= bit
				continue
			case "depth":
				n, ok := positive(strings.TrimSpace(v), 8)
				if !ok || n < uint64(extra[at]) || extra[at+2] != 0 || extra[at+1]&8 != 0 {
					return 0, nil
				}
				extra[at+2] = byte(n)
				continue
			case "reference", "metadata", "classtype", "target", "sid", "rev":
				closed = true
			default:
				return 0, nil
			}
		}
		if k == "content" {
			positiveSeen = true
		}
		base.WriteString(token)
		base.WriteByte(';')
	}
	if count == 0 {
		return 0, nil
	}
	sid, rec := hostLiteral(base.String(), buffer, flags|32)
	if sid == 0 {
		return 0, nil
	}
	return sid, append(append(rec, byte(count)), extra...)
}

// Only visible DNS labels are covered. A content may also be a fragment
// of a label, e.g. a prefix ending with a hyphen.
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

func tlsLiteral(line string) (uint32, []byte) {
	return tcpHostLiteral(line, tlsHeader, "tls.sni")
}

func tcpHostLiteral(line string, header *regexp.Regexp, buffer string) (uint32, []byte) {
	h := header.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	var flags byte
	if h[1] == "$EXTERNAL_NET" {
		flags = 16
	}
	return hostLiteral(h[2], buffer, flags)
}

func hostLiteral(options, buffer string, flags byte) (uint32, []byte) {
	var sid uint32
	var size uint16
	var content string
	seen := map[string]bool{}
	rest := strings.TrimSpace(options)
	for len(rest) > 0 {
		token, tail, end := strings.Cut(rest, ";")
		if !end {
			return 0, nil
		}
		rest = strings.TrimSpace(tail)
		k, v, has := strings.Cut(strings.TrimSpace(token), ":")
		v = strings.TrimSpace(v)
		if seen[k] && k != "reference" {
			return 0, nil
		}
		switch k {
		case "msg", "content":
			if len(v) < 3 || v[0] != '"' || v[len(v)-1] != '"' || strings.ContainsAny(v[1:len(v)-1], "\\\"") {
				return 0, nil
			}
			if k == "content" {
				content = v[1 : len(v)-1]
				// Neither adjacent label separators nor a wire label
				// containing a period are representable by gfw_dns_name.
				if !seen[buffer] || len(content) > 254 || strings.ContainsAny(content, "|\x00\r\n") ||
					strings.Contains(content, "..") {
					return 0, nil
				}
			}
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
		case "flow":
			if buffer == "dns.query" || v != "established,to_server" || seen[buffer] {
				return 0, nil
			}
		case buffer:
			if has || (buffer != "dns.query" && !seen["flow"]) {
				return 0, nil
			}
		case "dotprefix":
			if has || !seen[buffer] || content != "" || size != 0 {
				return 0, nil
			}
			flags |= 2
		case "bsize":
			n, ok := positive(v, 16)
			if !ok || !seen[buffer] || n > 254 {
				return 0, nil
			}
			size = uint16(n)
		case "isdataat":
			if buffer != "dns.query" || content == "" || v != "!1,relative" || seen["endswith"] {
				return 0, nil
			}
			flags |= 8
			seen["endswith"] = true
		case "fast_pattern", "endswith", "startswith", "nocase":
			if has || content == "" {
				return 0, nil
			}
			switch k {
			case "nocase":
				flags |= 1
			case "startswith":
				flags |= 4
			case "endswith":
				flags |= 8
			}
		default:
			return 0, nil
		}
		seen[k] = true
	}
	if !seen["msg"] || !seen["rev"] || sid == 0 || content == "" || (size != 0 && int(size) < len(content)) {
		return 0, nil
	}
	if buffer == "http.host" && (seen["nocase"] || strings.ToLower(content) != content) {
		return 0, nil
	}
	if buffer != "dns.query" {
		if !hostPattern.MatchString(content) || strings.Contains(content, ".-") ||
			strings.Contains(content, "-.") || strings.HasSuffix(content, "-") && flags&8 != 0 ||
			strings.HasPrefix(content, "-") && flags&4 != 0 ||
			(flags&2 == 0 && (size > 253 || len(content) > 253)) {
			return 0, nil
		}
		for _, label := range strings.Split(content, ".") {
			if len(label) > 63 {
				return 0, nil
			}
		}
	}
	rec := binary.BigEndian.AppendUint32(nil, sid)
	rec = append(rec, byte(len(content)), flags)
	rec = binary.BigEndian.AppendUint16(rec, size)
	return sid, append(rec, content...)
}

// DNSCandidates retains a count of the rejected input in the wire header.
// This is a diagnostic index for the named IPv4 home network, never a
// replacement policy for DNS over TCP, multiple questions or arbitrary DNS.
func DNSCandidates(src io.Reader, home netip.Prefix) ([]byte, DNSInventory, error) {
	b, r, err := hostCandidates(src, home, "dns", "GFD1", dnsLiteral)
	return b, DNSInventory{Active: r.Active, DNS: r.Protocol, Indexed: r.Indexed, Unsupported: r.Unsupported}, err
}

func TLSCandidates(src io.Reader, home netip.Prefix) ([]byte, TLSInventory, error) {
	b, r, err := hostCandidates(src, home, "tls", "GFT1", tlsLiteral)
	return b, TLSInventory{Active: r.Active, TLS: r.Protocol, Indexed: r.Indexed, Unsupported: r.Unsupported}, err
}

// The last magic byte identifies the tested HTTP parser semantics. Require
// an explicit choice: a mixed-case Host with a port differs between 7 and 8.
func HTTPCandidates(src io.Reader, home netip.Prefix, version int) ([]byte, HTTPInventory, error) {
	if version != 7 && version != 8 {
		return nil, HTTPInventory{}, errors.New("HTTP shadow requires reference version 7 or 8")
	}
	parse := httpLiteral
	if version == 7 {
		parse = func(line string) (uint32, []byte) { return tcpHostLiteral(line, httpHeader, "http.host") }
	}
	b, r, err := hostCandidates(src, home, "http", "GFH"+strconv.Itoa(version), parse)
	return b, HTTPInventory{Active: r.Active, HTTP: r.Protocol, Indexed: r.Indexed, Unsupported: r.Unsupported}, err
}

type hostInventory struct{ Active, Protocol, Indexed, Unsupported int }

func hostCandidates(src io.Reader, home netip.Prefix, proto, magic string, parse func(string) (uint32, []byte)) ([]byte, hostInventory, error) {
	var r hostInventory
	if src == nil || !home.IsValid() || !home.Addr().Is4() || home != home.Masked() || home.Bits() == 0 {
		return nil, r, errors.New("explicit IPv4 home network required")
	}
	b := make([]byte, 20)
	copy(b, magic)
	copy(b[12:], home.Addr().AsSlice())
	b[16] = byte(home.Bits())
	seen := map[uint32]bool{}
	scan := bufio.NewScanner(src)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r.Active++
		if f := strings.Fields(line); len(f) > 1 && f[1] == proto {
			r.Protocol++
		}
		sid, rec := parse(line)
		if sid == 0 {
			r.Unsupported++
			continue
		}
		if seen[sid] || len(seen) >= 65536 || len(b)+len(rec) > 16<<20 {
			return nil, r, fmt.Errorf("duplicate SID or %s capacity at active rule %d", proto, r.Active)
		}
		seen[sid] = true
		b = append(b, rec...)
		r.Indexed++
	}
	if err := scan.Err(); err != nil {
		return nil, r, err
	}
	if r.Indexed == 0 {
		return nil, r, fmt.Errorf("no %s candidates", proto)
	}
	binary.BigEndian.PutUint32(b[4:], uint32(r.Indexed))
	binary.BigEndian.PutUint32(b[8:], uint32(r.Unsupported))
	return b, r, nil
}

type Indicators struct {
	Action  string               `json:"action"`
	Domains *feed.Filter         `json:"domains,omitempty"`
	IP      *feed.Filter         `json:"ip,omitempty"`
	Files   []feed.FileIndicator `json:"files,omitempty"`
}

// Indexed keys are canonical. Keep exception tags distinct from feed hits.
func CompileIOC(f Indicators) ([]byte, error) {
	if err := f.Domains.Validate("domain"); err != nil {
		return nil, err
	}
	if err := f.IP.Validate("ip"); err != nil {
		return nil, err
	}
	b := make([]byte, 12)
	copy(b, "GFI1")
	switch f.Action {
	case "log":
		b[8] = 2
	case "drop":
		if len(f.Files) != 0 {
			return nil, errors.New("file IOC inspection supports log only")
		}
		b[8] = 3
	default:
		return nil, errors.New("explicit IOC log or drop action required")
	}
	var count uint32
	put := func(kind, bits byte, key []byte) {
		count++
		b = append(b, kind, bits, byte(len(key)), 0)
		b = append(b, key...)
	}
	if f.IP != nil {
		for i, group := range [][]string{f.IP.Values, f.IP.Exceptions} {
			for _, s := range group {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return nil, err
				}
				k := byte(1)
				if p.Addr().Is6() {
					k = 2
				}
				put(k|byte(i<<7), byte(p.Bits()), p.Addr().AsSlice())
			}
		}
	}
	if f.Domains != nil {
		for i, group := range [][]string{f.Domains.Values, f.Domains.Exceptions} {
			for _, s := range group {
				kind := byte(3 | i<<7)
				if base, ok := strings.CutPrefix(s, "*."); ok {
					kind |= 64
					s = base
				}
				put(kind, 0, []byte(s))
			}
		}
	}
	for _, file := range f.Files {
		if file.Algorithm != "sha256" || !feed.ValidHash(file.Algorithm, file.Hash) {
			return nil, errors.New("expected a SHA-256 file indicator")
		}
		value, _ := hex.DecodeString(file.Hash)
		put(4, 0, value)
	}
	if count == 0 || count > 1600000 || len(b) > 40<<20 {
		return nil, errors.New("empty or oversized IOC snapshot")
	}
	binary.BigEndian.PutUint32(b[4:], count)
	return b, nil
}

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

var dnsHeader = regexp.MustCompile(`^alert[ \t]+dns[ \t]+\$HOME_NET[ \t]+any[ \t]+->[ \t]+any[ \t]+any[ \t]*\((.*)\)$`)

func positive(s string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil && n > 0 && s[0] != '0'
}

// Only one content on dns.query. Reject unsupported modifiers, escapes,
// negation, ranges, conflicting actions and dependencies as whole rules.
func dnsLiteral(line string) (uint32, []byte) {
	h := dnsHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	var sid uint32
	var size uint16
	var content string
	var flags byte
	seen := map[string]bool{}
	rest := strings.TrimSpace(h[1])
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
				if !seen["dns.query"] || len(content) > 254 || strings.ContainsAny(content, "|\x00\r\n") ||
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
		case "dns.query":
			if has {
				return 0, nil
			}
		case "dotprefix":
			if has || !seen["dns.query"] || content != "" || size != 0 {
				return 0, nil
			}
			flags |= 2
		case "bsize":
			n, ok := positive(v, 16)
			if !ok || !seen["dns.query"] || n > 254 {
				return 0, nil
			}
			size = uint16(n)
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
	rec := binary.BigEndian.AppendUint32(nil, sid)
	rec = append(rec, byte(len(content)), flags)
	rec = binary.BigEndian.AppendUint16(rec, size)
	return sid, append(rec, content...)
}

// DNSCandidates retains a count of the rejected input in the wire header.
// This is a diagnostic index for the named IPv4 home network, never a
// replacement policy for DNS over TCP, multiple questions or arbitrary DNS.
func DNSCandidates(src io.Reader, home netip.Prefix) ([]byte, DNSInventory, error) {
	var r DNSInventory
	if src == nil || !home.IsValid() || !home.Addr().Is4() || home != home.Masked() || home.Bits() == 0 {
		return nil, r, errors.New("explicit IPv4 home network required")
	}
	b := make([]byte, 20)
	copy(b, "GFD1")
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
		if f := strings.Fields(line); len(f) > 1 && f[1] == "dns" {
			r.DNS++
		}
		sid, rec := dnsLiteral(line)
		if sid == 0 {
			r.Unsupported++
			continue
		}
		if seen[sid] || len(seen) >= 65536 || len(b)+len(rec) > 16<<20 {
			return nil, r, fmt.Errorf("duplicate SID or DNS capacity at active rule %d", r.Active)
		}
		seen[sid] = true
		b = append(b, rec...)
		r.Indexed++
	}
	if err := scan.Err(); err != nil {
		return nil, r, err
	}
	if r.Indexed == 0 {
		return nil, r, errors.New("no DNS candidates")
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

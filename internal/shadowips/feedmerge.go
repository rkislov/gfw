package shadowips

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// FeedCoverage describes the complete, ordered input shared by all four
// projections. Host positions in GFU8, GFU9, GFUA and GFUB do not count as additional alerts.
type FeedCoverage struct {
	BaseSHA, LocalSHA    string
	Base, Local, Indexed int
	DNS                  DNSInventory
	TLS                  TLSInventory
	Host                 HTTPInventory
	URI                  URIInventory
}

var feedSID = regexp.MustCompile("(?i)\\bsid\\s*:\\s*([0-9]+)")

// For an already pinned GFW subscription etSID checked that there is exactly
// one SID. Avoid the regexp for the common spelling in a large snapshot.
func pinnedSID(b []byte) (uint32, error) {
	var digits []byte
	if at := bytes.Index(b, []byte("sid:")); at > 0 && (b[at-1] == ' ' || b[at-1] == ';' || b[at-1] == '\t') {
		rest := bytes.TrimSpace(b[at+4:])
		if i := bytes.IndexByte(rest, ';'); i > 0 {
			digits = bytes.TrimSpace(rest[:i])
		}
	}
	if digits == nil {
		m := feedSID.FindSubmatch(b)
		if m == nil {
			return 0, errors.New("missing ET SID")
		}
		digits = m[1]
	}
	v, e := strconv.ParseUint(string(digits), 10, 32)
	if e != nil || v == 0 {
		return 0, errors.New("invalid ET SID")
	}
	return uint32(v), nil
}

type feedPrefix struct {
	records int
	body    []byte
}

func (p *feedPrefix) add(rec []byte) {
	p.records++
	p.body = append(p.body, rec...)
}

func (p *feedPrefix) prepend(base []byte, active, baseCount int) ([]byte, int, error) {
	records := int(binary.BigEndian.Uint32(base[4:8]))
	if records+int(binary.BigEndian.Uint32(base[8:12])) != baseCount {
		return nil, 0, errors.New("ET rule count mismatch")
	}
	records += p.records
	if records > 65536 || records > active || len(p.body)+len(base) > 16<<20 {
		return nil, 0, errors.New("combined index exceeds capacity")
	}
	out := make([]byte, 0, len(base)+len(p.body))
	out = append(out, base[:20]...)
	out = append(out, p.body...)
	out = append(out, base[20:]...)
	binary.BigEndian.PutUint32(out[4:8], uint32(records))
	binary.BigEndian.PutUint32(out[8:12], uint32(active-records))
	return out, records, nil
}

// MergeFeed places locally compiled alerts before the subscription as in
// GFW's ET renderer. pinned is the decompressed, previously validated
// Subscription.Packed. Only local rules need their predicates compiled.
// Unsupported local conditions reject the entire overlay, never a partial
// projection. The original filter and the full IDS policy stay in place.
func MergeFeed(src, pinned, local io.Reader, home netip.Prefix, zipSHA string) (map[string][]byte, FeedCoverage, error) {
	empty := FeedCoverage{}
	if pinned == nil || local == nil {
		return nil, empty, errors.New("missing local policy")
	}
	var r FeedCoverage
	var dns, tls, http int
	used := map[uint32]bool{}
	var prefix [4]feedPrefix
	version := byte('8')
	for i, input := range []io.Reader{pinned, local} {
		maxSize := int64(128 << 20)
		if i == 1 {
			maxSize = 4 << 20
		}
		limit := &io.LimitedReader{R: input, N: maxSize + 1}
		h := sha256.New()
		scan := bufio.NewScanner(io.TeeReader(limit, h))
		scan.Buffer(nil, 1<<20)
		for scan.Scan() {
			b := bytes.TrimSpace(scan.Bytes())
			if len(b) == 0 || b[0] == '#' {
				continue
			}
			switch {
			case bytes.HasPrefix(b, []byte("alert dns ")):
				dns++
			case bytes.HasPrefix(b, []byte("alert tls ")):
				tls++
			case bytes.HasPrefix(b, []byte("alert http ")):
				http++
			default:
				if f := bytes.Fields(b); len(f) > 1 {
					switch string(f[1]) {
					case "dns":
						dns++
					case "http":
						http++
					case "tls":
						tls++
					}
				}
			}
			var sid uint32
			if i == 0 {
				r.Base++
				var err error
				sid, err = pinnedSID(b)
				if err != nil {
					return nil, empty, err
				}
			} else {
				r.Local++
				line := string(b)
				var rec []byte
				if sid, rec = dnsLiteral(line); sid != 0 {
					prefix[0].add(rec)
				} else if sid, rec = tlsLiteral(line); sid != 0 {
					prefix[1].add(rec)
				} else if sid, rec = httpLiteral(line); sid != 0 {
					prefix[2].add(rec)
					prefix[3].add(binary.BigEndian.AppendUint32([]byte{0}, sid))
				} else if sid, rec = uriLiteral(line); sid != 0 {
					version = uriVersion(version, rec)
					prefix[3].add(rec)
				} else {
					return nil, empty, fmt.Errorf("unsupported local rule %d", r.Local)
				}
			}
			if used[sid] || len(used) >= 1<<20 {
				return nil, empty, fmt.Errorf("duplicate SID %d or oversized policy", sid)
			}
			used[sid] = true
		}
		if err := scan.Err(); err != nil {
			return nil, empty, err
		}
		if limit.N == 0 {
			return nil, empty, errors.New("oversized policy")
		}
		sum := fmt.Sprintf("%x", h.Sum(nil))
		if i == 0 {
			r.BaseSHA = sum
		} else {
			r.LocalSHA = sum
		}
	}
	images, err := BindFeed(src, home, r.BaseSHA, zipSHA)
	if err != nil {
		return nil, empty, err
	}
	n := r.Base + r.Local
	var counts [4]int
	for j, name := range strings.Fields("dns.bin tls.bin host.bin uri.bin") {
		images[name], counts[j], err = prefix[j].prepend(images[name], n, r.Base)
		if err != nil {
			return nil, empty, err
		}
	}
	if version > images["uri.bin"][3] {
		images["uri.bin"][3] = version
	}
	r.DNS = DNSInventory{n, dns, counts[0], n - counts[0]}
	r.TLS = TLSInventory{n, tls, counts[1], n - counts[1]}
	r.Host = HTTPInventory{n, http, counts[2], n - counts[2]}
	r.URI = URIInventory{n, http, counts[2], counts[3] - counts[2], n - counts[3]}
	r.Indexed = counts[0] + counts[1] + counts[3]
	if r.Indexed > n || counts[0] > dns || counts[1] > tls || counts[3] > http {
		return nil, empty, errors.New("inconsistent protocol inventory")
	}
	return images, r, nil
}

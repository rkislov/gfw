package feed

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// Filter pins a downloaded list and keeps locally entered exceptions separate.
type Filter struct {
	SHA256     string   `json:"sha256"`
	Values     []string `json:"values"`
	Exceptions []string `json:"exceptions,omitempty"`
}

const MaxFilterBytes = 1 << 20 // threshold for packing IP lists
const MaxDomainFile = 12 << 20
const MaxIPFile = 12 << 20
const MaxPackedIPs = 4 << 20
const MaxExceptions = 256

func CanonicalIP(value string) (string, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return "", ErrInvalidData
		}
		addr = addr.Unmap()
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	if prefix.Addr().Is4In6() {
		return "", ErrInvalidData
	}
	return prefix.Masked().String(), nil
}

func CanonicalDomain(value string) (string, error) {
	value, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(value), "."))
	if err != nil || len(value) > 253 || !strings.Contains(value, ".") {
		return "", ErrInvalidData
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", ErrInvalidData
		}
	}
	return value, nil
}

func canonicalException(value string) (string, error) {
	base, wildcard := strings.CutPrefix(value, "*.")
	name, err := CanonicalDomain(base)
	if _, ipErr := netip.ParseAddr(name); err != nil || ipErr == nil || strings.Contains(base, "*") {
		return "", ErrInvalidData
	}
	if wildcard {
		return "*." + name, nil
	}
	return name, nil
}

func (f *Filter) Validate(kind string) error {
	if f == nil {
		return nil
	}
	hash, err := hex.DecodeString(f.SHA256)
	if err != nil || len(hash) != 32 || len(f.Values) == 0 {
		return errors.New("Security Feed: нужен SHA-256 снимка, непустой список")
	}
	if len(f.Exceptions) > MaxExceptions {
		return fmt.Errorf("Security Feed: указано %d исключений, допустимо до %d", len(f.Exceptions), MaxExceptions)
	}
	var buf [64]byte
	var size, packed int
	for group, values := range [][]string{f.Values, f.Exceptions} {
		for _, v := range values {
			size += len(v) + 1
			if kind != "ip" && group == 0 && size > MaxDomainFile {
				return errors.New("Security Feed: список превышает лимит развёртывания 12 МиБ")
			}
			if kind == "ip" {
				if strings.Contains(v, ":") {
					packed += 17
				} else {
					packed += 5
				}
				if packed > MaxPackedIPs {
					return errors.New("Security Feed: упакованный список IP превышает 4 МиБ")
				}
				// Validate canonical CIDRs without allocating a new string per prefix.
				// A parsed IPv4 host with literal /32 already has canonical spelling.
				if ip, host := strings.CutSuffix(v, "/32"); host {
					if addr, e := netip.ParseAddr(ip); e == nil && addr.Is4() {
						continue
					}
				}
				p, err := netip.ParsePrefix(v)
				if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() || string(p.AppendTo(buf[:0])) != v {
					return fmt.Errorf("Security Feed: некорректная запись %q", v)
				}
				continue
			}
			normalize := CanonicalDomain
			if group == 1 {
				normalize = canonicalException
			}
			norm, err := normalize(v)
			if err != nil || v != norm {
				return fmt.Errorf("Security Feed: некорректная запись %q", v)
			}
		}
	}
	return nil
}

func NewFilter(kind, sha string, normalized []byte, exceptions []string) (*Filter, error) {
	limit := MaxDomainFile
	if kind == "ip" {
		limit = MaxIPFile
	}
	if len(normalized) > limit {
		return nil, fmt.Errorf("Security Feed: размер списка %.2f МиБ, допустимо до %d МиБ", float64(len(normalized))/(1<<20), limit>>20)
	}
	excluded, err := NormalizeExceptions(kind, exceptions)
	if err != nil {
		return nil, err
	}
	f := &Filter{
		SHA256:     sha,
		Values:     strings.Split(strings.TrimSuffix(string(normalized), "\n"), "\n"),
		Exceptions: excluded,
	}
	return f, f.Validate(kind)
}

type FilterSummary struct {
	SHA256     string `json:"sha256"`
	Count      int    `json:"count"`
	Exceptions int    `json:"exceptions"`
}

func (f *Filter) Summary() *FilterSummary {
	if f == nil {
		return nil
	}
	return &FilterSummary{SHA256: f.SHA256, Count: len(f.Values), Exceptions: len(f.Exceptions)}
}

func NormalizeExceptions(kind string, exceptions []string) ([]string, error) {
	if len(exceptions) > MaxExceptions {
		return nil, fmt.Errorf("Security Feed: указано %d исключений, допустимо до %d", len(exceptions), MaxExceptions)
	}
	normalize := canonicalException
	if kind == "ip" {
		normalize = CanonicalIP
	}
	excluded := make([]string, 0, len(exceptions))
	for _, value := range exceptions {
		value = strings.TrimSpace(value)
		norm, err := normalize(value)
		if err != nil {
			return nil, fmt.Errorf("Security Feed: неверное исключение %q", value)
		}
		excluded = append(excluded, norm)
	}
	slices.Sort(excluded)
	return slices.Compact(excluded), nil
}

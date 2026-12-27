package policy

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Imported snapshots travel with the revision so rollback and boot never
// depend on a network fetch. Each record is a prefix length and 4 or 16 bytes
// in network order. JSON encodes the binary slice as base64.
type AddressSource struct {
	Registry        string `json:"registry_updated_at,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	Count           int    `json:"count"`
	Data            []byte `json:"data"`
}

const MaxSourceBytes = 1350 * 1024

func (src AddressSource) visit(family string, fn func(netip.Prefix) bool) error {
	if src.Registry != "" {
		if _, err := time.Parse(time.RFC3339, src.Registry); err != nil || src.Name != RegistryURL || src.Kind != "https" {
			return errors.New("проверьте дату реестра РКН")
		}
	}
	data := src.Data
	if len(data) == 0 || len(data) > MaxSourceBytes {
		return errSnapshot
	}
	width := 5
	if family == "ipv6" {
		width = 17
		if data[0] == 0 {
			var err error
			data, err = src.unpackIPv6()
			if err != nil {
				return err
			}
		}
	} else if data[0] == 0 {
		return src.visitPacked(fn)
	}
	if len(data)%width != 0 || len(data)/width != src.Count {
		return errSnapshot
	}
	for ; len(data) > 0; data = data[width:] {
		addr, _ := netip.AddrFromSlice(data[1:width])
		p := netip.PrefixFrom(addr, int(data[0]))
		if !p.IsValid() || p.Bits() == 0 || addr.Is4In6() || p != p.Masked() {
			return errors.New("недопустимая сеть в источнике адресов")
		}
		if fn != nil && !fn(p) {
			break
		}
	}
	return nil
}

func (g AddressGroup) validateSources() error {
	if len(g.Sources) > 16 {
		return errors.New("в группе допускается до 16 источников")
	}
	seen := map[string]bool{}
	for _, src := range g.Sources {
		if (src.Kind != "feed" && src.Kind != "file" && src.Kind != "https" && !(src.Kind == "geoip" && CountryCode(src.Name))) || len(src.Name) > 512 || strings.TrimSpace(src.Name) == "" || strings.ContainsAny(src.Name, "\r\n\x00") {
			return errors.New("недопустимое имя или тип источника адресов")
		}
		if n := src.IntervalMinutes; n != 0 && (src.Kind == "file" || n < 5 || n > 10080) {
			return errors.New("автообновление доступно для Security Feed, GeoIP и HTTPS с интервалом от 5 до 10 080 минут")
		}
		key := src.Kind + ":" + src.Name
		if seen[key] {
			return errors.New("источник уже добавлен")
		}
		seen[key] = true
		if err := src.visit(g.Family, nil); err != nil {
			return err
		}
	}
	return nil
}

func (g AddressGroup) hasAddress(address netip.Addr) bool {
	if inNetworks(g.Networks, address) {
		return true
	}
	for _, src := range g.Sources {
		found := false
		_ = src.visit(g.Family, func(p netip.Prefix) bool {
			found = p.Contains(address)
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

func cloneSources(sources []AddressSource) []AddressSource {
	out := slices.Clone(sources)
	for i := range out {
		out[i].Data = slices.Clone(out[i].Data)
	}
	return out
}

func CountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

const RegistryURL = "https://feed.kislovs.ru/feeds/v1/networks/rkn.txt"
const MaxPackedCount = 600000

// Zero is never a valid prefix length here. It marks a delta-coded IPv4
// snapshot. A low bit of 1 means an explicit prefix byte follows the delta.
func PackIPv4(sorted []netip.Prefix) ([]byte, error) {
	data := []byte{0}
	var prev uint32
	for i, p := range sorted {
		if !p.Addr().Is4() || p.Bits() <= 0 || p != p.Masked() || i >= MaxPackedCount {
			return nil, errors.New("недопустимый снимок IPv4")
		}
		a := p.Addr().As4()
		current := binary.BigEndian.Uint32(a[:])
		if current < prev {
			return nil, errors.New("нарушен порядок IPv4")
		}
		delta := uint64(current-prev) << 1
		if p.Bits() < 32 {
			delta++
			data = append(binary.AppendUvarint(data, delta), byte(p.Bits()))
		} else {
			data = binary.AppendUvarint(data, delta)
		}
		prev = current
	}
	if len(data) > MaxSourceBytes || len(sorted) == 0 {
		return nil, errors.New("проверьте размер снимка IPv4")
	}
	return data, nil
}
func (src AddressSource) visitPacked(fn func(netip.Prefix) bool) error {
	bad := errors.New("повреждён сжатый снимок IPv4")
	if len(src.Data) > MaxSourceBytes || src.Count < 1 || src.Count > MaxPackedCount {
		return bad
	}
	data := src.Data[1:]
	var addr uint64
	for range src.Count {
		delta, n := binary.Uvarint(data)
		if n <= 0 || delta>>1 > 0xffffffff-addr {
			return bad
		}
		addr += delta >> 1
		data = data[n:]
		bits := 32
		if delta&1 != 0 {
			if len(data) == 0 || data[0] == 0 || data[0] >= 32 {
				return bad
			}
			bits = int(data[0])
			data = data[1:]
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(addr))
		p := netip.PrefixFrom(netip.AddrFrom4(b), bits)
		if p != p.Masked() {
			return bad
		}
		if fn != nil && !fn(p) {
			return nil
		}
	}
	if len(data) != 0 {
		return bad
	}
	return nil
}

var errSnapshot = errors.New("повреждён или слишком велик снимок списка адресов")

// IPv6 marker 0 precedes one zlib stream of sorted 17-byte records.
// Bound both the compressed size and the decompressed record count.
func PackIPv6(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%17 != 0 || len(raw) > MaxPackedCount*17 {
		return nil, errSnapshot
	}
	var buf bytes.Buffer
	buf.WriteByte(0)
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxSourceBytes {
		return nil, errSnapshot
	}
	return buf.Bytes(), nil
}

func (src AddressSource) unpackIPv6() ([]byte, error) {
	if src.Count < 1 || src.Count > MaxPackedCount {
		return nil, errSnapshot
	}
	r := bytes.NewReader(src.Data[1:])
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, errSnapshot
	}
	defer zr.Close()
	want := src.Count * 17
	data, err := io.ReadAll(io.LimitReader(zr, int64(want)+1))
	if err != nil || len(data) != want || r.Len() != 0 {
		return nil, errSnapshot
	}
	return data, nil
}

func (c *Config) HasPackedIPv6() bool {
	if c == nil {
		return false
	}
	for _, g := range c.AddressGroups {
		if g.Family != "ipv6" {
			continue
		}
		for _, src := range g.Sources {
			if len(src.Data) > 0 && src.Data[0] == 0 {
				return true
			}
		}
	}
	return false
}

func (c *Config) HasPacked() bool {
	if c == nil {
		return false
	}
	for _, g := range c.AddressGroups {
		for _, src := range g.Sources {
			if src.Registry != "" || len(src.Data) > 0 && src.Data[0] == 0 {
				return true
			}
		}
	}
	return false
}

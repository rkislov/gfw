package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Imported snapshots travel with the revision so rollback and boot never
// depend on a network fetch. Each record is a prefix length and 4 or 16 bytes
// in network order. JSON encodes the binary slice as base64.
type AddressSource struct {
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	Count           int    `json:"count"`
	Data            []byte `json:"data"`
}

const MaxSourceBytes = 1350 * 1024

func (src AddressSource) visit(family string, fn func(netip.Prefix) bool) error {
	width := 5
	if family == "ipv6" {
		width = 17
	}
	if len(src.Data) == 0 || len(src.Data) > MaxSourceBytes || len(src.Data)%width != 0 || len(src.Data)/width != src.Count {
		return errors.New("повреждён или слишком велик снимок списка адресов")
	}
	for data := src.Data; len(data) > 0; data = data[width:] {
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

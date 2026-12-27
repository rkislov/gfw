package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

const maxSourceFile = 8 << 20

func sourceLimit(kind, name string) int {
	if kind == "https" && name == policy.RegistryURL {
		return 32 << 20
	}
	return maxSourceFile
}

// The HTTP publication time may change even if the upstream dump is frozen.
func registryCheck(now time.Time, stamp string, previous ...string) error {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return errors.New("Источник не сообщил дату реестра РКН")
	}
	if t.After(now.Add(5 * time.Minute)) {
		return errors.New("Дата реестра РКН в будущем")
	}
	if now.Sub(t) > 7*24*time.Hour {
		return fmt.Errorf("Реестр РКН от %s старше 7 дней", t.UTC().Format("02.01.2006"))
	}
	for _, v := range previous {
		if old, e := time.Parse(time.RFC3339, v); e == nil && t.Before(old) {
			return errors.New("Реестр РКН старше ранее полученного снимка")
		}
	}
	return nil
}

var reservedRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicFeedAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return false
	}
	if addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return false
	}
	for _, prefix := range reservedRanges {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func readAddressURL(ctx context.Context, raw string) ([]byte, error) {
	return downloadAddressURL(ctx, raw, nil)
}

func downloadAddressURL(ctx context.Context, raw string, registry *string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("Укажите ссылку HTTPS на открытый список без логина, параметров или нестандартного порта")
	}
	timeout := 12 * time.Second
	if raw == policy.RegistryURL {
		timeout = 40 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return nil, errors.New("Не удалось определить адрес источника")
	}
	for _, ip := range ips {
		if !publicFeedAddress(ip) {
			return nil, errors.New("Для HTTPS-импорта требуется общедоступный адрес. Внутренний список загрузите из файла.")
		}
	}
	// Dial only previously checked IPs. TLS still verifies the original host.
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: 4 * time.Second}
			for _, ip := range ips {
				conn, e := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
				if e == nil {
					return conn, nil
				}
			}
			return nil, errors.New("источник недоступен")
		}}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("Неверная ссылка")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("Не удалось получить список по HTTPS")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Источник вернул HTTP %d. Нужна прямая ссылка без перенаправлений", resp.StatusCode)
	}
	if registry != nil && raw == policy.RegistryURL {
		if t, e := time.Parse(time.RFC3339, resp.Header.Get("X-Registry-Updated-At")); e == nil {
			*registry = t.UTC().Format(time.RFC3339)
		}
	}
	return io.ReadAll(io.LimitReader(resp.Body, int64(sourceLimit("https", raw))+1))
}

type sourcePreview struct {
	Warning    string               `json:"warning,omitempty"`
	Source     policy.AddressSource `json:"source"`
	Other      int                  `json:"other"`
	Duplicates int                  `json:"duplicates"`
	Sample     []string             `json:"sample"`
}

func parseAddressSource(raw []byte, kind, name, family string) (sourcePreview, error) {
	out := sourcePreview{Source: policy.AddressSource{Kind: kind, Name: name}}
	if limit := sourceLimit(kind, name); len(raw) > limit {
		return out, fmt.Errorf("Ограничение размера списка составляет %d МиБ", limit>>20)
	}
	width := 5
	if family == "ipv6" {
		width = 17
	}
	seen := make(map[netip.Prefix]bool)
	scan := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	line := 0
	for scan.Scan() {
		line++
		text, _, _ := strings.Cut(scan.Text(), "#")
		text, _, _ = strings.Cut(text, ";")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		p, err := netip.ParsePrefix(text)
		if err != nil {
			addr, e := netip.ParseAddr(text)
			if e != nil || addr.Zone() != "" {
				return out, fmt.Errorf("Строка %d. Нужен один IP или CIDR", line)
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return out, fmt.Errorf("Строка %d. Проверьте адрес сети и маску, /0 запрещён", line)
		}
		if p.Addr().Is4() != (family == "ipv4") {
			out.Other++
			continue
		}
		if seen[p] {
			out.Duplicates++
			continue
		}
		if len(seen) >= policy.MaxPackedCount {
			return out, errors.New("Список превышает лимит снимка. Разделите или сократите источник.")
		}
		seen[p] = true
	}
	if scan.Err() != nil || len(seen) == 0 {
		return out, errors.New("Нет адресов выбранного семейства или строка слишком длинная")
	}
	values := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		values = append(values, p)
	}
	slices.SortFunc(values, func(a, b netip.Prefix) int { return a.Compare(b) })
	out.Source.Count = len(values)
	pack := len(values)*width > policy.MaxSourceBytes || (kind == "https" && name == policy.RegistryURL && len(values) > 50000)
	if width == 5 && pack {
		data, err := policy.PackIPv4(values)
		if err != nil {
			return out, err
		}
		out.Source.Data = data
		for _, p := range values[:6] {
			out.Sample = append(out.Sample, p.String())
		}
		return out, nil
	}
	out.Source.Data = make([]byte, 0, len(values)*width)
	for _, p := range values {
		if len(out.Sample) < 6 {
			out.Sample = append(out.Sample, p.String())
		}
		out.Source.Data = append(out.Source.Data, byte(p.Bits()))
		out.Source.Data = append(out.Source.Data, p.Addr().AsSlice()...)
	}
	if pack {
		data, err := policy.PackIPv6(out.Source.Data)
		if err != nil {
			return out, err
		}
		out.Source.Data = data
	}
	return out, nil
}

func (s *Server) addressSource(w http.ResponseWriter, r *http.Request) {
	var registry string
	family := r.URL.Query().Get("family")
	kind := r.URL.Query().Get("kind")
	if family != "ipv4" && family != "ipv6" {
		fail(w, 400, "Выберите IPv4 или IPv6")
		return
	}
	var raw []byte
	var err error
	name := ""
	switch kind {
	case "geoip":
		name = strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("country")))
		if !policy.CountryCode(name) {
			fail(w, 422, "Введите две латинские буквы кода страны")
			return
		}
		raw, err = s.fetchSource(r.Context(), kind, name)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
	case "feed":
		name = "feed.kislovs.ru / ips.txt"
		if r.URL.Query().Get("live") == "1" {
			raw, err = s.fetchSource(r.Context(), kind, name)
			if err != nil {
				fail(w, 422, err.Error())
				return
			}
		} else {
			raw, err = s.Store.ReadFeedFile(r.Context(), "ips.txt", true)
		}
		if err != nil {
			fail(w, 409, "Сначала обновите подписку Security Feed в разделе «Блокировки и фиды».")
			return
		}
	case "file":
		name = r.URL.Query().Get("name")
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxSourceFile))
	case "https":
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
		if e != nil {
			fail(w, 400, "Ссылка должна быть не длиннее 512 байт")
			return
		}
		name = strings.TrimSpace(string(body))
		raw, err = downloadAddressURL(r.Context(), name, &registry)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
	default:
		fail(w, 400, "Неизвестный источник")
		return
	}
	if err != nil || strings.TrimSpace(name) == "" || len(name) > 512 || strings.ContainsAny(name, "\r\n\x00") {
		fail(w, 400, "Проверьте имя и размер файла. Лимит загрузки 8 МиБ.")
		return
	}
	result, err := parseAddressSource(raw, kind, name, family)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	result.Source.Registry = registry
	if kind == "https" && name == policy.RegistryURL {
		if e := registryCheck(time.Now(), registry); e != nil {
			result.Warning = e.Error()
		}
	}
	if result.Warning == "" && kind == "https" {
		for _, l := range policy.SystemLists {
			if name == l.URL() {
				s.systemSnapshots.Store(l.GroupID(family), systemDigest(result.Source))
			}
		}
	}
	respond(w, 200, result)
}

// Authorize only snapshots actually fetched by the controller. Existing
// confirmed or scheduled data remains usable after an offline restart.
func systemDigest(src policy.AddressSource) [32]byte {
	src.IntervalMinutes = 0
	raw, _ := json.Marshal(src)
	return sha256.Sum256(raw)
}

func (s *Server) verifySystemLists(old, next policy.Config) bool {
	for _, g := range next.AddressGroups {
		if !strings.HasPrefix(g.ID, policy.SystemPrefix) {
			continue
		}
		if len(g.Sources) != 1 {
			return false
		}
		hash := systemDigest(g.Sources[0])
		known := false
		for _, prev := range old.AddressGroups {
			if prev.ID == g.ID && len(prev.Sources) == 1 {
				known = hash == systemDigest(prev.Sources[0])
				break
			}
		}
		if !known {
			got, ok := s.systemSnapshots.Load(g.ID)
			if !ok || got != hash {
				return false
			}
		}
	}
	return true
}

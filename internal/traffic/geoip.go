package traffic

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/feed/transfer"
)

// GeoSnapshot identifies a verified dictionary. Empty Slot keeps the legacy
// administrator-managed gfw_geoip dictionary in use.
type GeoSnapshot struct {
	Generation int64  `json:"generation,string"`
	Slot       string `json:"slot"`
	Edition    string `json:"edition"`
	SHA256     string `json:"sha256"`
	Prefixes   int    `json:"prefixes"`
}

const maxGeoArchive = 24 << 20

var badGeo = errors.New("Некорректная или неполная база DB-IP")

func downloadGeo(ctx context.Context, now time.Time) ([]byte, string, error) {
	// Allow a slow transfer to make progress while bounding all attempts.
	// Keep time in the five-minute job for ingestion and dictionary reload.
	ctx, cancel := context.WithTimeout(ctx, 135*time.Second)
	defer cancel()
	client := geoDownloadClient()
	defer client.CloseIdleConnections()
	return fetchGeoEdition(ctx, now, client)
}

// A stalled HTTP/2 session can outlive a cancelled stream. The infrequent
// archive fetch should redial on each retry, without closing other clients.
func geoDownloadClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 12 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchGeoEdition(ctx context.Context, now time.Time, client *http.Client) ([]byte, string, error) {
	for i := 0; i < 2; i++ {
		edition := time.Date(now.Year(), now.Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
		req, err := http.NewRequestWithContext(ctx, "GET", "https://download.db-ip.com/free/dbip-country-lite-"+edition+".csv.gz", nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Accept-Encoding", "identity")
		data, _, err := transfer.Fetch(ctx, client, req, maxGeoArchive)
		if errors.Is(err, transfer.HTTPError(http.StatusNotFound)) && i == 0 {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("Загрузка DB-IP: %w", err)
		}
		return data, edition, nil
	}
	return nil, "", badGeo
}

// A DB-IP range is inclusive. Cover it exactly, never round outwards.
func geoRange(out *bytes.Buffer, lo, hi netip.Addr, cc string) int {
	count := 0
	for {
		bits := lo.BitLen()
		last := lo
		raw := lo.As16()
		for bits > 0 {
			j := lo.BitLen() - bits
			mask := byte(1 << (j % 8))
			if raw[15-j/8]&mask != 0 {
				break
			}
			raw[15-j/8] |= mask
			candidate := netip.AddrFrom16(raw)
			if lo.Is4() {
				candidate = candidate.Unmap()
			}
			if candidate.Compare(hi) > 0 {
				break
			}
			last = candidate
			bits--
		}
		out.WriteString(netip.PrefixFrom(lo, bits).String())
		out.WriteByte('\t')
		out.WriteString(cc)
		out.WriteByte('\n')
		count++
		if last == hi {
			return count
		}
		lo = last.Next()
	}
}

func parseGeo(ctx context.Context, data []byte) ([]byte, int, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, 0, badGeo
	}
	defer gz.Close()
	src := &io.LimitedReader{R: gz, N: 96 << 20}
	scan := bufio.NewScanner(src)
	scan.Buffer(make([]byte, 256), 256)
	var out bytes.Buffer
	var last netip.Addr
	var n, v4, v6 int
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		row := strings.Split(scan.Text(), ",")
		if len(row) != 3 {
			return nil, 0, badGeo
		}
		a, e1 := netip.ParseAddr(row[0])
		b, e2 := netip.ParseAddr(row[1])
		cc := row[2]
		if e1 != nil || e2 != nil || a.Zone() != "" || b.Zone() != "" || a.BitLen() != b.BitLen() || a.Compare(b) > 0 || last.Compare(a) >= 0 ||
			len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return nil, 0, badGeo
		}
		last = b
		if cc == "ZZ" {
			continue
		}
		if a.Is4() {
			v4++
		} else {
			v6++
		}
		n += geoRange(&out, a, b, cc)
		if n > 3000000 || out.Len() > 112<<20 {
			return nil, 0, badGeo
		}
	}
	if scan.Err() != nil || src.N == 0 || v4 < 100000 || v6 < 100000 || !last.Is6() || last.Next().IsValid() {
		return nil, 0, badGeo
	}
	return out.Bytes(), n, nil
}

func (c *ClickHouse) UpdateGeo(ctx context.Context, old GeoSnapshot) (GeoSnapshot, error) {
	data, edition, err := downloadGeo(ctx, time.Now().UTC())
	if err != nil {
		return old, err
	}
	if edition < old.Edition {
		return old, errors.New("У поставщика доступна только более старая база")
	}
	next := GeoSnapshot{Edition: edition, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Slot: "a"}
	if old.Slot == "a" {
		next.Slot = "b"
	}
	if old.SHA256 == next.SHA256 && old.Generation != 0 && (old.Slot == "a" || old.Slot == "b") {
		valid, e := c.geoLoaded(ctx, old)
		if e != nil {
			return old, e
		}
		if valid {
			old.Edition = edition
			return old, nil
		}
	}
	next.Generation = time.Now().UnixNano()
	rows, n, err := parseGeo(ctx, data)
	if err != nil {
		return old, err
	}
	next.Prefixes = n
	if old.Prefixes > 0 && n < old.Prefixes*8/10 {
		return old, badGeo
	}
	if err = c.installGeo(ctx, next, rows); err != nil {
		return old, err
	}
	return next, nil
}

func (c *ClickHouse) installGeo(ctx context.Context, s GeoSnapshot, rows []byte) error {
	if s.Slot != "a" && s.Slot != "b" {
		return badGeo
	}
	// Independent HTTP timeout for bulk writes. Do not change the collector client.
	target := c.destination
	target.NativePort = ""
	ch := Connect(target)
	ch.client.Timeout = 60 * time.Second
	t := "gfw_geo_ranges_" + s.Slot
	d := "gfw_geoip_" + s.Slot
	if err := ch.execute(ctx, "TRUNCATE TABLE "+t, nil); err != nil {
		return fmt.Errorf("Проверьте схему GeoIP и права ClickHouse (%s): %w", t, err)
	}
	gen := s.Generation
	q := fmt.Sprintf("INSERT INTO %s SELECT network,country,toUInt64(%d) FROM input('network String, country String') FORMAT TabSeparated", t, gen)
	if err := ch.execute(ctx, q, bytes.NewReader(rows)); err != nil {
		return fmt.Errorf("Загрузка таблицы GeoIP: %w", err)
	}
	// The dictionary reloads on change. Verify the loaded generation, including
	// the actual prefix count, before the server may publish this slot.
	deadline := time.Now().Add(90 * time.Second)
	for {
		valid, e := ch.geoLoaded(ctx, s)
		if e != nil {
			return e
		}
		if valid {
			q := fmt.Sprintf("SELECT dictGetOrDefault('%s','country',tuple(toUInt32(toIPv4('1.1.1.1'))),''),dictGetOrDefault('%s','country',tuple(IPv6StringToNum('2606:4700:4700::1111')),'')", d, d)
			b, err := ch.request(ctx, q, nil, nil)
			if err != nil {
				return fmt.Errorf("Проверьте право dictGet: %w", err)
			}
			if len(strings.Fields(string(b))) != 2 {
				return badGeo
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("ClickHouse не подтвердил новую версию словаря GeoIP")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func (c *ClickHouse) geoLoaded(ctx context.Context, s GeoSnapshot) (bool, error) {
	d := "gfw_geoip_" + s.Slot
	q := fmt.Sprintf("SELECT count(),min(generation),max(generation) FROM %s", d)
	want := fmt.Sprintf("%d\t%d\t%d", s.Prefixes, s.Generation, s.Generation)

	b, err := c.request(ctx, q, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Проверка словаря %s: %w", d, err)
	}
	return strings.TrimSpace(string(b)) == want, nil
}

// CountryNetworks reads only the installed generation, not a staging import.
func (c *ClickHouse) CountryNetworks(ctx context.Context, s GeoSnapshot, code string) ([]byte, error) {
	if (s.Slot != "a" && s.Slot != "b") || s.Generation <= 0 || s.Prefixes <= 0 || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return nil, badGeo
	}
	q := fmt.Sprintf("SELECT network FROM gfw_geo_ranges_%s WHERE generation=%d AND country='%s' ORDER BY network FORMAT TabSeparated", s.Slot, s.Generation, code)
	raw, err := c.requestLimited(ctx, q, nil, nil, 8<<20)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("для страны нет сетей в активной базе GeoIP")
	}
	return raw, nil
}

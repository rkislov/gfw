package traffic

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGeoRange(t *testing.T) {
	for _, test := range []struct{ lo, hi, want string }{
		{"192.0.2.1", "192.0.2.6", "192.0.2.1/32\tAU\n192.0.2.2/31\tAU\n192.0.2.4/31\tAU\n192.0.2.6/32\tAU\n"},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::/32\tAU\n"},
		{"255.255.255.255", "255.255.255.255", "255.255.255.255/32\tAU\n"},
	} {
		var b bytes.Buffer
		geoRange(&b, netip.MustParseAddr(test.lo), netip.MustParseAddr(test.hi), "AU")
		if b.String() != test.want {
			t.Fatal(b.String())
		}
	}
	if _, _, err := parseGeo(context.Background(), []byte("bad")); err == nil {
		t.Fatal("invalid feed accepted")
	}
}

func TestGeoArchive(t *testing.T) {
	file := os.Getenv("GFW_TEST_GEO_ARCHIVE")
	if file == "" {
		t.Skip("requires DB-IP CSV.gz")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rows, n, err := parseGeo(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(n, len(rows))
	if os.Getenv("GFW_ISOLATED_REPORT_TEST") == "1" {
		c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "gfw"})
		if err := c.installGeo(ctx, GeoSnapshot{Slot: "a", Generation: 123, Prefixes: n}, rows); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGeoInactiveSlotOnly(t *testing.T) {
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		count++
		if strings.Contains(q, "ranges_a") || strings.Contains(q, "geoip_a") {
			t.Error("active slot touched", q)
		}
		switch {
		case q == "TRUNCATE TABLE gfw_geo_ranges_b":
		case strings.HasPrefix(q, "INSERT INTO gfw_geo_ranges_b "):
			w.WriteHeader(503)
		default:
			t.Error(q)
		}
	}))
	defer srv.Close()
	c := Connect(Destination{URL: srv.URL, Database: "gfw"})
	if err := c.installGeo(context.Background(), GeoSnapshot{Slot: "b", Generation: 4, Prefixes: 1}, []byte("192.0.2.0/24\tAU\n")); err == nil || count != 2 {
		t.Fatal(err, count)
	}
	if err := c.installGeo(context.Background(), GeoSnapshot{Slot: "x"}, nil); err == nil {
		t.Fatal("invalid slot")
	}
}
func TestGeoQuerySlot(t *testing.T) {
	for _, s := range []string{"a", "b", ""} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d := "gfw_geoip"
			if s != "" {
				d += "_" + s
			}
			if strings.Count(r.URL.Query().Get("query"), "'"+d+"'") != 2 {
				t.Error("unexpected dictionary")
			}
			io.WriteString(w, `{"data":[]}`)
		}))
		c := Connect(Destination{URL: srv.URL, Database: "gfw"})
		_, err := c.ReportGeo(context.Background(), map[string][]string{"mode": {"flows"}, "field": {"src_country"}, "sort": {"volume"}, "limit": {"10"}, "minutes": {"60"}}, s)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}
func TestCountryNetworks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if !strings.Contains(q, "gfw_geo_ranges_b WHERE generation=123 AND country='RU'") {
			t.Error(q)
		}
		w.Write([]byte("192.0.2.0/24\n"))
	}))
	defer srv.Close()
	c := Connect(Destination{URL: srv.URL, Database: "gfw"})
	snap := GeoSnapshot{Slot: "b", Generation: 123, Prefixes: 1}
	if b, e := c.CountryNetworks(t.Context(), snap, "RU"); e != nil || string(b) != "192.0.2.0/24\n" {
		t.Fatal(e)
	}
	for _, code := range []string{"ru", "X'", "USA", ""} {
		if _, e := c.CountryNetworks(t.Context(), snap, code); e == nil {
			t.Fatal(code)
		}
	}
}

type geoTransport func(*http.Request) (*http.Response, error)

func (f geoTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestGeoRetriesIncompleteBodyBeforeParsing(t *testing.T) {
	n := 0
	c := &http.Client{Transport: geoTransport(func(r *http.Request) (*http.Response, error) {
		n++
		if r.URL.Host != "download.db-ip.com" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("unexpected DB-IP request")
		}
		status := 200
		raw := "whole"
		if n == 1 {
			if !strings.HasSuffix(r.URL.Path, "2027-01.csv.gz") {
				t.Fatal("wrong month")
			}
			status = 404
		} else if !strings.HasSuffix(r.URL.Path, "2026-12.csv.gz") {
			t.Fatal("wrong fallback month")
		} else if n == 2 {
			raw = "bad"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(raw)), ContentLength: 5}, nil
	})}
	raw, edition, err := fetchGeoEdition(t.Context(), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), c)
	if err != nil || edition != "2026-12" || string(raw) != "whole" || n != 3 {
		t.Fatal(edition, err, n)
	}
}

func TestGeoRedialsForEachAttempt(t *testing.T) {
	peers := make(chan string, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peers <- r.RemoteAddr
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := geoDownloadClient()
	defer client.CloseIdleConnections()
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	for i := 0; i < 2; i++ {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 503 {
			t.Fatal(res.StatusCode, err)
		}
	}
	if <-peers == <-peers {
		t.Fatal("GeoIP retry reused the failed connection")
	}
}

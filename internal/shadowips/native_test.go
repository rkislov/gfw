package shadowips

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
)

func TestDNSExclusionPredicates(t *testing.T) {
	rules := strings.Split(`alert dns $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; dns.query; content:".example"; nocase; endswith; content:!"safe.example"; depth:12; nocase; content:!".zone.example"; endswith; sid:501; rev:1;)
alert dns $HOME_NET any -> any any (msg:"suffix"; dns.query; content:".example"; nocase; isdataat:!1,relative; sid:502; rev:1;)
`, "\n")
	sid, b := dnsLiteral(rules[0])
	if sid != 501 || len(b) < 17 || b[5] != 16|32|1|8 || string(b[16:]) != "\x02\x0c\x01\x0csafe.example\x0d\x08\x00.zone.example" {
		t.Fatalf("bad DNS exclusion encoding %d %x", sid, b)
	}
	sid, b = dnsLiteral(rules[1])
	if sid != 502 || len(b) != 16 || b[5] != 1|8 {
		t.Fatalf("bad DNS end condition %d %x", sid, b)
	}
	for _, bad := range []string{
		"depth:11;", "depth:0;", "depth:256;", "depth:12; depth:12;",
		"depth:20; endswith;", "distance:1;", "nocase;", "startswith;",
		`content:!"one"; content:!"two"; content:!"three";`,
		`content:!"..";`, `content:!"bad|00|";`, `content:"second";`,
		"threshold:type limit, track by_src, count 1, seconds 60;",
	} {
		if sid, _ := dnsLiteral(strings.Replace(rules[0], "depth:12;", bad, 1)); sid != 0 {
			t.Errorf("accepted unsupported predicate %q", bad)
		}
	}
	for _, bad := range []string{"isdataat:1,relative;", "isdataat:!1;", "isdataat:!1,relative; endswith;", "endswith; isdataat:!1,relative;"} {
		if sid, _ := dnsLiteral(strings.Replace(rules[1], "isdataat:!1,relative;", bad, 1)); sid != 0 {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDNSCandidates(t *testing.T) {
	home := netip.MustParsePrefix("192.0.2.0/24")
	valid := "alert dns $HOME_NET any -> any any (" +
		"msg:\"test\"; dns.query; dotprefix; content:\".example\"; nocase; endswith; sid:100; rev:1;)"
	var input strings.Builder
	fmt.Fprintln(&input, "# ignored")
	fmt.Fprintln(&input, valid)
	cases := [][2]string{
		{"alert", "drop"}, {"dns ", "udp "}, {"$HOME_NET", "any"}, {"sid:100", "sid:0"},
		{"sid:100", "sid:100; sid:101"}, {"sid:100", "sid:4294967296"},
		{"content:", "content:!"}, {".example", "ex|2e|ample"}, {".example", "a\\b"},
		{".example", "..example"},
		{"nocase;", "pcre:\"/example/\";"}, {"nocase;", "distance:0;"}, {"nocase;", "bsize:7;"},
		{"nocase;", "content:\"2\";"}, {"nocase;", "nocase:1;"}, {"dns.query;", ""},
	}
	for _, pair := range cases {
		bad := strings.Replace(valid, pair[0], pair[1], 1)
		if id, _ := dnsLiteral(bad); id != 0 {
			t.Errorf("accepted %q", bad)
		}
		fmt.Fprintln(&input, bad)
	}
	b, s, err := DNSCandidates(strings.NewReader(input.String()), home)
	if err != nil || s.Indexed != 1 || s.Unsupported != len(cases) || s.Active != s.Indexed+s.Unsupported ||
		s.DNS != len(cases) || string(b[:4]) != "GFD1" || binary.BigEndian.Uint32(b[20:]) != 100 ||
		b[25] != 11 || string(b[28:]) != ".example" {
		t.Fatalf("inventory=%+v image=%x err=%v", s, b, err)
	}
	for _, v := range []string{"", valid + "\n" + valid, valid + "\n" + strings.Repeat("x", 70000)} {
		if image, _, err := DNSCandidates(strings.NewReader(v), home); err == nil || image != nil {
			t.Fatalf("bad input produced image")
		}
	}
	for _, prefix := range []string{"192.0.2.1/24", "::/0", "0.0.0.0/0", "2001:db8::/32"} {
		if _, _, err := DNSCandidates(strings.NewReader(valid), netip.MustParsePrefix(prefix)); err == nil {
			t.Fatal(prefix)
		}
	}
}

func TestIOCPolicy(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	filter := func(name string) *feed.Filter { return &feed.Filter{SHA256: sum, Values: []string{name}} }
	file := []feed.FileIndicator{{Algorithm: "sha256", Hash: sum}}
	for _, bad := range []Indicators{
		{}, {Action: "log"}, {Action: "allow", Domains: filter("example.org")},
		{Action: "drop", Files: file}, {Action: "log", Files: []feed.FileIndicator{{Algorithm: "md5", Hash: sum[:32]}}},
		{Action: "log", Files: []feed.FileIndicator{{Algorithm: "sha256", Hash: "aa"}}},
		{Action: "log", Domains: filter("*.example.org")}, {Action: "log", IP: filter("192.0.2.1/24")},
		{Action: "drop", IP: filter("::/0")}, {Action: "log", Domains: &feed.Filter{Values: []string{"test.example"}}},
	} {
		if b, e := CompileIOC(bad); e == nil || b != nil {
			t.Fatalf("accepted: %+v", bad)
		}
	}
	b, e := CompileIOC(Indicators{Action: "drop", IP: filter("192.0.2.0/24")})
	if e != nil || len(b) != 20 || string(b[:4]) != "GFI1" || b[8] != 3 || b[12] != 1 || b[13] != 24 {
		t.Fatal(b, e)
	}
}

func TestHTTPCandidates(t *testing.T) {
	home := netip.MustParsePrefix("192.0.2.0/24")
	valid := `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"control"; flow:established,to_server; http.host; dotprefix; content:".example"; endswith; fast_pattern; sid:27; rev:1;)`
	lines := []string{valid, strings.NewReplacer("$EXTERNAL_NET", "any", "sid:27", "sid:28").Replace(valid)}
	for _, change := range [][2]string{
		{"alert", "drop"}, {"http.host", "http.host.raw"}, {"http.host", "http.uri"},
		{"to_server", "to_client"}, {"flow:established,to_server;", ""}, {"EXTERNAL_NET any", "EXTERNAL_NET 80"},
		{"fast_pattern;", "nocase;"}, {"example", "EXAMPLE"}, {"example", "ex ample"},
		{"endswith;", "distance:0;"}, {"endswith;", `content:"other";`}, {"endswith;", "flowbits:isset,x;"},
		{"content:", "content:!"}, {"dotprefix;", "bsize:4;"}, {"example", "a..b"},
	} {
		lines = append(lines, strings.Replace(valid, change[0], change[1], 1))
	}
	b, s, err := HTTPCandidates(strings.NewReader(strings.Join(lines, "\n")), home, 8)
	if err != nil || len(b) != 52 || string(b[:4]) != "GFH8" || b[25] != 26 || b[41] != 10 ||
		s.HTTP != len(lines) || s.Active != len(lines) || s.Indexed != 2 || s.Unsupported != len(lines)-2 {
		t.Fatalf("HTTP index %x inventory %+v err=%v", b, s, err)
	}
	if data, _, err := HTTPCandidates(strings.NewReader(valid), home, 7); err != nil || string(data[:4]) != "GFH7" {
		t.Fatal("missing HTTP 7 profile")
	}
	if data, _, err := HTTPCandidates(strings.NewReader(valid), home, 0); err == nil || data != nil {
		t.Fatal("accepted unspecified HTTP profile")
	}
	if data, _, err := HTTPCandidates(strings.NewReader(valid+"\n"+valid), home, 8); err == nil || data != nil {
		t.Fatal("duplicate HTTP SID accepted")
	}
}

func TestTLSCandidates(t *testing.T) {
	home := netip.MustParsePrefix("192.0.2.0/24")
	base := `alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"control"; flow:established,to_server; tls.sni; dotprefix; bsize:8; content:".ExAmple"; startswith; endswith; nocase; sid:42; rev:1;)`
	any := strings.NewReplacer("$EXTERNAL_NET", "any", "sid:42", "sid:43").Replace(base)
	bad := [][2]string{
		{"alert", "drop"}, {"$HOME_NET", "any"}, {"$EXTERNAL_NET", "$HOME_NET"},
		{"any (", "443 ("}, {"->", "<>"}, {"established,to_server", "to_client"},
		{"flow:established,to_server;", ""}, {"tls.sni", "tls.subject"},
		{"dotprefix;", "to_lowercase;"}, {"bsize:8", "bsize:7"},
		{"nocase;", "flowbits:isset,x;"}, {"nocase;", "nocase; nocase;"},
		{"content:", "content:!"}, {".ExAmple", ".ExAmple."}, {".ExAmple", ".-name"},
		{".ExAmple", ".bad_1"}, {".ExAmple", ".bad..1"}, {".ExAmple", ".bad-"},
	}
	lines := []string{base, any}
	for _, pair := range bad {
		v := strings.Replace(base, pair[0], pair[1], 1)
		if sid, _ := tlsLiteral(v); sid != 0 {
			t.Errorf("accepted %q", v)
		}
		lines = append(lines, v)
	}
	b, s, err := TLSCandidates(strings.NewReader(strings.Join(lines, "\n")), home)
	if err != nil || s.Active != len(lines) || s.TLS != len(lines) || s.Indexed != 2 || s.Unsupported != len(bad) ||
		len(b) != 52 || string(b[:4]) != "GFT1" || b[25] != 31 || b[41] != 15 || binary.BigEndian.Uint16(b[26:]) != 8 ||
		string(b[28:36]) != ".ExAmple" || binary.BigEndian.Uint32(b[36:]) != 43 {
		t.Fatalf("inventory=%+v image=%x err=%v", s, b, err)
	}
	for _, r := range []string{base + "\n" + base, "", "alert dns $HOME_NET any -> any any ()"} {
		if b, _, err := TLSCandidates(strings.NewReader(r), home); err == nil || b != nil {
			t.Fatal("expected rejection")
		}
	}
}

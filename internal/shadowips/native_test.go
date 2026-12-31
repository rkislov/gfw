package shadowips

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
)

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

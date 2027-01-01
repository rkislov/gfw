package shadowips

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestHTTPChoicesAndExclusions(t *testing.T) {
	const prefix = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.host; content:".demo"; `
	const end = ` sid:17; rev:1;)`
	const relative = `pcre:"/(?:red|blue)\.test/R";`
	const suffix = `pcre:"/\.demo\.(red|blue)$/";`
	const except = `content:!"ok."; depth:3; `
	for _, tc := range []struct {
		extra string
		flags byte
		tail  string
	}{
		{relative, 80, "\x01\x02\x08red.test\x09blue.test"},
		{suffix, 80, "\x02\x02\x09.demo.red\x0a.demo.blue"},
		{except + suffix, 112, "\x01\x03\x00\x03ok.\x02\x02\x09.demo.red\x0a.demo.blue"},
		{except, 48, "\x01\x03\x00\x03ok."},
		{`content:!"ok.demo"; depth:7; endswith;`, 48, "\x01\x07\x08\x07ok.demo"},
	} {
		sid, rec := httpLiteral(prefix + tc.extra + end)
		if sid != 17 || rec[5] != tc.flags || string(rec[13:]) != tc.tail {
			t.Fatalf("%v: %x", tc, rec)
		}
		if data, _, err := HTTPCandidates(strings.NewReader(prefix+tc.extra+end), netip.MustParsePrefix("192.0.2.0/24"), 7); err == nil || data != nil {
			t.Fatal("extended rule in legacy profile")
		}
	}
	for _, bad := range []string{
		relative + " nocase;", relative + suffix, except + relative, except + "depth:4;", except + "nocase;", `content:!"ok.demo"; depth:8; endswith;`, `content:!"ok.demo"; endswith; depth:7;`,
		`pcre:"/a(b|c).test/";`, `pcre:"/(red|blue)?/";`, `pcre:"/(red|blue)/i";`, `pcre:"/^(red|blue)/";`,
		`pcre:"/(red||blue)/";`, `pcre:"/(?:a|(b|c))/";`, `pcre:"/x\(a|b)/";`, `pcre:"/(a|b)\d/R";`,
		`pcre:"/(` + strings.Repeat("x|", 16) + `y)/";`, `content:!"good"; within:4;`,
	} {
		if sid, b := httpLiteral(prefix + bad + end); sid != 0 || b != nil {
			t.Errorf("dropped a condition in %s", bad)
		}
	}
}

func TestHTTPAbsentHeaders(t *testing.T) {
	const prefix = `alert http $HOME_NET any -> any any (msg:"lab"; flow:established,to_server; http.host; content:"demo.test"; endswith; `
	const headers = `http.header_names; to_lowercase; content:!"|0d 0a|referer|0d 0a|"; content:!"|0d 0a|accept";`
	const end = ` sid:21; rev:1;)`
	uri := strings.NewReplacer("-> any", "-> $EXTERNAL_NET", "http.host", "http.uri").Replace(prefix)
	sid, h := httpLiteral(prefix + headers + end)
	if sid != 21 || h[5] != 128|8 || !bytes.HasSuffix(h, []byte("demo.test\x05")) {
		t.Fatalf("%x", h)
	}
	sid, u := uriLiteral(uri + headers + end)
	if sid != 21 || u[0] != 64|32|2 || !bytes.HasSuffix(u, []byte("demo.test\x05")) {
		t.Fatalf("%x", u)
	}
	folded := strings.ReplaceAll(headers, `";`, `"; nocase;`)
	if id, got := httpLiteral(prefix + folded + end); id != 21 || !bytes.Equal(got, h) {
		t.Errorf("redundant nocase changed Host mask")
	}
	if id, got := uriLiteral(uri + folded + end); id != 21 || !bytes.Equal(got, u) {
		t.Errorf("redundant nocase changed URI mask")
	}
	for _, bad := range []string{
		strings.Replace(headers, "to_lowercase;", "to_lowercase; nocase;", 1),
		strings.Replace(headers, "to_lowercase;", "", 1), strings.Replace(headers, "!", "", 1),
		strings.Replace(headers, "referer", "unknown", 1), headers + " nocase; nocase;", headers + " depth:8;",
		headers + headers, headers + " flowbits:isset,x;", `http.header_names; to_lowercase;`,
	} {
		if s, _ := httpLiteral(prefix + bad + end); s != 0 {
			t.Errorf("accepted Host %s", bad)
		}
		if s, _ := uriLiteral(uri + bad + end); s != 0 {
			t.Errorf("accepted URI %s", bad)
		}
	}
}

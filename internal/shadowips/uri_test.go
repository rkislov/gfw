package shadowips

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestURIGap(t *testing.T) {
	const prefix = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.uri; content:"/"; `
	const end = ` sid:9; rev:1;)`
	for _, tt := range []struct {
		re   string
		dist uint16
		fold byte
	}{{`/one.+two/`, 2, 0}, {`/one.*two/i`, 1, 1}, {`/one\s+two/i`, 65535, 1}} {
		sid, rec := uriLiteral(prefix + `pcre:"` + tt.re + `";` + end)
		if sid != 9 || len(rec) != 25 || rec[5] != 3 || rec[12] != tt.fold || rec[19] != tt.fold ||
			binary.BigEndian.Uint16(rec[13:]) != 0 || binary.BigEndian.Uint16(rec[20:]) != tt.dist ||
			string(rec[15:18]) != "one" || string(rec[22:]) != "two" {
			t.Errorf("wrong encoding %q: %x", tt.re, rec)
		}
	}
	for _, expr := range []string{`"/.+one.+two.*three/i"`, `"/one.+two.*three/i"`} {
		terms, ok := uriGap(expr)
		if !ok || len(terms) != 3 || terms[0] != (uriPart{"one", true, -1}) || terms[1] != (uriPart{"two", true, 1}) || terms[2] != (uriPart{"three", true, 0}) {
			t.Fatalf("%s: %+v", expr, terms)
		}
	}
	parts, ok := uriGap(`"/one\(.+two/i"`)
	if !ok || parts[0].text != "one(" {
		t.Fatal(parts)
	}
	for _, bad := range []string{
		`pcre:"/^one.+two/";`, `pcre:"/one.+two$/";`, `pcre:"/one.+two/Ri";`, `pcre:"/one.+two/ism";`,
		`pcre:"/one.+two.+three\\/";`, `pcre:"/a.*b.*c.*d.*e.*f.*g.*h/";`, `pcre:"/one\s*two/";`, `pcre:"/one\w+two/";`, `pcre:"/one\.+two/";`,
		`pcre:"/one.+(two|three)/";`, `pcre:"/one.+two/"; content:"x";`, `pcre:"/one.+two/"; nocase;`,
		`pcre:"/one.+two/"; distance:0;`, `pcre:"/one.+two/"; fast_pattern;`, `pcre:!"/one.+two/";`,
		`pcre:"/one.+two/"; pcre:"/one.*two/";`, `pcre:"/one.+/";`, `pcre:"/.+two/";`,
	} {
		if sid, b := uriLiteral(prefix + bad + end); sid != 0 || b != nil {
			t.Errorf("partial predicate %q", bad)
		}
	}
}

func TestURIMethodAndAnchors(t *testing.T) {
	const rule = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.method; content:"GET"; nocase; http.uri; content:"/item"; startswith; content:"tail"; distance:2; endswith; sid:19; rev:1;)`
	for _, tt := range []struct {
		verb string
		code byte
	}{{"GET", 4}, {"HEAD", 8}, {"POST", 12}} {
		line := strings.Replace(rule, "GET", tt.verb, 1)
		for _, z := range []struct {
			header string
			scope  byte
		}{
			{"$HOME_NET any -> $EXTERNAL_NET", 2},
			{"$EXTERNAL_NET any -> $HOME_NET", 1},
			{"any any -> [$HOME_NET,$HTTP_SERVERS]", 3},
		} {
			input := strings.Replace(line, "$HOME_NET any -> $EXTERNAL_NET", z.header, 1)
			data, stats, err := URICandidates(strings.NewReader(input), netip.MustParsePrefix("192.0.2.0/24"))
			if err != nil || stats.URIs != 1 || string(data[:4]) != "GFU9" || data[20] != tt.code|z.scope|48 || data[25] != 2 || data[27] != 0 || binary.BigEndian.Uint16(data[37:]) != 3 {
				t.Fatalf("bad criteria for %s/%d: %x %v", tt.verb, z.scope, data, err)
			}
		}
	}
	for _, bad := range [][2]string{
		{"GET", "DELETE"}, {"GET", "G"}, {"GET", "get"}, {"http.method;", "http.method; http.method;"},
		{"http.method;", "http.method:GET;"}, {`content:"GET";`, ""},
		{`content:"GET";`, `content:!"GET";`}, {`content:"GET";`, `content:"GET"; content:"POST";`},
		{"nocase;", "nocase; nocase;"}, {"http.uri;", "http.request_body;"},
		{"startswith;", "startswith; startswith;"}, {"startswith;", "startswith:1;"},
		{"endswith;", `endswith; content:"z";`}, {"endswith;", `endswith; pcre:"/a.*b/";`},
		{"endswith;", "startswith;"}, {"/item", "item"}, {"/item", "/./item"}, {"/item", "/foo/../item"},
		{"$EXTERNAL_NET", "$HTTP_SERVERS"}, {"$HOME_NET", "any"},
	} {
		if sid, b := uriLiteral(strings.Replace(rule, bad[0], bad[1], 1)); sid != 0 || b != nil {
			t.Errorf("incomplete condition accepted: %q", bad)
		}
	}
}

func TestURIProjection(t *testing.T) {
	home := netip.MustParsePrefix("192.0.2.0/24")
	const a = `alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"lab"; flow:established,to_server; http.uri; content:"left"; nocase; content:"right"; distance:0; fast_pattern; sid:17; rev:1;)`
	const b = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.host; content:"lab.example"; sid:16; rev:1;)`
	const c = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.uri; content:"two"; content:"one"; sid:2; rev:1;)`
	const invalid = `drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; flow:established,to_server; http.uri; content:"stop"; sid:20; rev:1;)`
	data, r, err := URICandidates(strings.NewReader(strings.Join([]string{a, b, c, invalid}, "\n")), home)
	if err != nil || r != (URIInventory{4, 4, 1, 2, 1}) {
		t.Fatal(r, err)
	}
	if string(data[:4]) != "GFU8" || binary.BigEndian.Uint32(data[4:]) != 3 || binary.BigEndian.Uint32(data[8:]) != 1 || data[16] != 24 {
		t.Fatalf("bad header %x", data[:20])
	}
	want := []byte{1, 0, 0, 0, 17, 2, 4, 1, 0, 0, 'l', 'e', 'f', 't', 5, 0, 0, 1, 'r', 'i', 'g', 'h', 't', 0, 0, 0, 0, 16, 2, 0, 0, 0, 2, 2, 3, 0, 0, 0, 't', 'w', 'o', 3, 0, 0, 0, 'o', 'n', 'e'}
	if string(data[20:]) != string(want) {
		t.Fatalf("bad record %x", data[20:])
	}
	for _, bad := range []string{b, a + "\n" + a, a + "\n" + strings.Replace(b, "sid:16", "sid:17", 1)} {
		if data, _, err := URICandidates(strings.NewReader(bad), home); err == nil || data != nil {
			t.Fatal("empty or ambiguous URI policy accepted")
		}
	}
	for _, m := range [][2]string{
		{"alert ", "drop "}, {"$HTTP_SERVERS", "$OTHER_NET"}, {"$EXTERNAL_NET", "$HOME_NET"}, {"any ->", "443 ->"}, {"established,to_server", "to_client,established"},
		{"http.uri;", "http.uri.raw;"}, {"http.uri;", "http.uri; nocase;"}, {"http.uri;", "http.uri; distance:0;"},
		{"left", "le|6|t"}, {"left", "%61"}, {"left", "a+b"}, {"left", "left right"}, {"left", ""}, {"nocase;", "nocase; nocase;"},
		{"distance:0;", "distance:-1;"}, {"distance:0;", "distance:00;"}, {"distance:0;", "distance:0; distance:1;"},
		{"distance:0;", "within:32;"}, {"distance:0;", "distance:8193;"}, {"distance:0;", "http.host;"},
		{`content:"right"`, `content:!"right"`}, {"fast_pattern;", "flowbits:isset,x;"}, {"fast_pattern;", "fast_pattern:only;"},
		{"fast_pattern;", strings.Repeat(`content:"foo";`, 7)}, {"rev:1;", ""}, {"sid:17;", "sid:20; sid:17;"},
	} {
		if sid, b := uriLiteral(strings.Replace(a, m[0], m[1], 1)); sid != 0 || b != nil {
			t.Errorf("accepted change %v", m)
		}
	}
}

func TestURIExtensions(t *testing.T) {
	const prefix = `alert http $EXTERNAL_NET any -> any any (msg:"lab"; flow:established,to_server; `
	const tail = ` sid:28; rev:1;)`
	for _, tt := range []struct {
		rule, literal, extra string
	}{
		{`http.uri; content:"/ab|3f 78|y|3D|";`, "/ab?xy=", "\x04"},
		{`http.uri; bsize:>256; content:"/test";`, "/test", "\x06\x01\x00"},
		{`http.request_line; content:"xyz|28|";`, "xyz(", "\x05"},
	} {
		line := prefix + tt.rule + tail
		sid, data := uriLiteral(line)
		if sid != 28 || len(data) != 10+len(tt.literal)+len(tt.extra) || data[0] != 129 || int(data[6]) != len(tt.literal) || string(data[10:]) != tt.literal+tt.extra {
			t.Fatalf("bad encoding %q: %x", tt.rule, data)
		}
		image, _, err := URICandidates(strings.NewReader(line), netip.MustParsePrefix("192.0.2.0/24"))
		if err != nil || string(image[:4]) != "GFUA" {
			t.Fatalf("extended index: %v", err)
		}
	}
	for _, bad := range []string{"x||", "x|21", "x|0|", "x|0g|", "x|2b|", "x|25|", "x|22|", "x|5c|", "x|00|", "x|80|", "x|7c|", "x|3f  61|", strings.Repeat("x", 255) + "|41|"} {
		if _, ok := uriContent(bad); ok {
			t.Errorf("accepted ambiguous content %q", bad)
		}
	}
	for _, bad := range []string{
		`http.uri; bsize:>=3; content:"a";`, `http.uri; bsize:>8192; content:"a";`,
		`http.uri; bsize:>01; content:"a";`, `http.uri; content:"a"; bsize:>5;`,
		`http.request_line; http.uri; content:"a";`, `http.uri; http.request_line; content:"a";`,
		`http.request_line; bsize:>2; content:"a";`, `http.request_line; content:"/a"; startswith;`,
		`http.method; content:"GET"; http.request_line; content:"a";`,
		`http.request_line; content:"a"; flowbits:set,example;`,
	} {
		if sid, b := uriLiteral(prefix + bad + tail); sid != 0 || b != nil {
			t.Errorf("unsupported condition accepted: %s", bad)
		}
	}
}

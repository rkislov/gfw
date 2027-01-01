package shadowips

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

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
		{"alert ", "drop "}, {"$HTTP_SERVERS", "any"}, {"$EXTERNAL_NET", "$HOME_NET"}, {"any ->", "443 ->"}, {"established,to_server", "to_client,established"},
		{"http.uri;", "http.uri.raw;"}, {"http.uri;", "http.uri; nocase;"}, {"http.uri;", "http.uri; distance:0;"},
		{"left", "le|66|t"}, {"left", "%61"}, {"left", "a+b"}, {"left", "left right"}, {"left", ""}, {"nocase;", "nocase; nocase;"},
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

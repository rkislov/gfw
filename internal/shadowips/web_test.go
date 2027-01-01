package shadowips

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestWebStreamProjection(t *testing.T) {
	const host = `alert http $HOME_NET any -> any any (msg:"h"; flow:established,to_server; http.host; content:"host.invalid"; sid:91; rev:1;)`
	const uri = `alert http $HOME_NET any -> any any (msg:"u"; flow:established,to_server; http.uri; content:"/unit"; sid:92; rev:1;)`
	const raw = `alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"case (one)"; flow:established,to_server; content:"Lab Note"; nocase; sid:12; rev:1;)`
	home := netip.MustParsePrefix("192.0.2.0/24")
	policy := host + "\n" + raw + "\n" + uri
	got, inv, err := WebCandidates(strings.NewReader(policy), home)
	if err != nil || inv.Stream != 1 || inv.Hosts != 1 || inv.URIs != 1 || inv.HTTP != 2 || inv.Active != 3 || inv.Unsupported != 0 ||
		string(got[:4]) != "GFUC" || binary.BigEndian.Uint32(got[4:]) != 3 || binary.BigEndian.Uint16(got[18:]) != 1 ||
		!bytes.Equal(got[25:41], append([]byte{1, 0, 0, 0, 12, 32, 8, 1}, []byte("Lab Note")...)) {
		t.Fatalf("bad stream projection %v %#v %x", err, inv, got)
	}
	old, h, err := URICandidates(strings.NewReader(policy), home)
	if err != nil || string(old[:4]) != "GFUB" || h.Unsupported != 1 {
		t.Fatalf("legacy index changed %#v %v", h, err)
	}
	for _, change := range [][2]string{
		{"alert tcp", "drop tcp"}, {"$EXTERNAL_NET", "$CUSTOM"}, {"$HTTP_PORTS", "80"}, {"$HTTP_SERVERS", "any"},
		{"established,to_server", "to_client,established"}, {"established,to_server", "only_stream"},
		{"nocase;", "nocase; threshold:type limit, track by_src, count 1, seconds 60;"},
		{"nocase;", "flowbits:set,flag;"}, {"nocase;", "offset:3;"}, {"nocase;", "nocase; nocase;"},
		{"nocase;", `content:"extra";`}, {"Lab Note", "Lab|20|Note"}, {"Lab Note", ""}, {"Lab Note", strings.Repeat("x", 256)},
		{"sid:12;", "sid:0;"}, {"rev:1;", ""}, {"nocase;", "http.uri;"},
	} {
		bad := host + "\n" + strings.Replace(raw, change[0], change[1], 1) + "\n" + uri
		b, r, e := WebCandidates(strings.NewReader(bad), home)
		if e != nil || r.Stream != 0 || r.Unsupported != 1 || !bytes.Equal(b, old) {
			t.Errorf("partial predicate %q: %#v %v", change, r, e)
		}
	}
	for _, dup := range []string{"12", "91", "92"} {
		if b, _, e := WebCandidates(strings.NewReader(policy+"\n"+strings.Replace(raw, "sid:12;", "sid:"+dup+";", 1)), home); e == nil || b != nil {
			t.Errorf("duplicate %s", dup)
		}
	}
}

package shadowips

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestFlowDependencies(t *testing.T) {
	const base = `alert http $HOME_NET any -> any any (msg:"host"; flow:established,to_server; http.host; content:"unit.invalid"; sid:1; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"uri"; flow:established,to_server; http.uri; content:"/unit"; sid:2; rev:1;)`
	const set = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"set"; flow:established,to_server; flowbits:set,Some.Key; http.uri; content:"/hit"; sid:3; rev:1;)`
	const get = `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"reply"; flow:established,to_client; flowbits:isset,Some.Key; http.stat_code; content:"200"; file.data; content:"lamp"; nocase; fast_pattern; sid:4; rev:1;)`
	lab := netip.MustParsePrefix("192.0.2.0/24")
	run := func(extra ...string) ([]byte, FlowInventory) {
		t.Helper()
		text := strings.Join(append([]string{base}, extra...), "\n")
		b, r, err := FlowCandidates(strings.NewReader(text), lab)
		if err != nil || r.Hosts+r.URIs+r.Stream+r.Readers+r.Unsupported != r.Active {
			t.Fatal(r, err)
		}
		return b, r
	}
	index, r := run(get, set)
	if r.Bits != 1 || r.Setters != 1 || r.Readers != 1 || string(index[:4]) != "GFUD" || index[17] != 1 || binary.BigEndian.Uint32(index[4:]) != 4 {
		t.Fatal(r)
	}
	plain, r := run(get)
	if r.Readers != 0 || r.Unsupported != 1 || r.Bits != 0 {
		t.Fatal(r)
	}
	old, _, err := WebCandidates(strings.NewReader(base+"\n"+get), lab)
	if err != nil || !bytes.Equal(plain, old) {
		t.Fatal(err)
	}
	for _, change := range []string{"unset", "toggle", "setx", "SET"} {
		unknown := "alert tcp any any -> any any (flowbits:" + change + ",Some.Key; sid:8; rev:1;)"
		image, r := run(set, get, unknown)
		if r.Bits != 0 || r.Unsupported != 3 || r.Setters != 0 || r.Readers != 0 || image[3] == 'D' {
			t.Fatalf("unresolved mutation %s %#v", change, r)
		}
	}
	for _, opt := range []string{"flowbits:noalert;", "http.cookie; content:\"k=v\";", "http.host; content:!\".invalid\"; endswith; nocase;", "offset:5;", "threshold:type limit,track by_src,count 1,seconds 60;"} {
		unsupported := strings.Replace(set, "sid:3;", opt+" sid:5;", 1)
		if _, r := run(set, get, unsupported); r.Unsupported != 3 || r.Readers != 0 {
			t.Errorf("partial dependency %s %#v", opt, r)
		}
	}
	for _, change := range [][2]string{{"isset", "isnotset"}, {"Some.Key", "some.Key"}, {"200", "20"}, {"file.data", "http.header"}, {"nocase;", "distance:0;"}, {"sid:4;", "flowbits:noalert; sid:4;"}} {
		if _, r := run(set, strings.Replace(get, change[0], change[1], 1)); r.Unsupported != 1 || r.Readers != 0 || r.Setters != 1 {
			t.Error(change, r)
		}
	}
	for _, predicate := range []string{`http.cookie; content:"k=a"; nocase;`, `http.host; content:!".other.invalid"; endswith;`} {
		if _, r := run(get, strings.Replace(set, "sid:3;", predicate+" sid:3;", 1)); r.Setters != 1 || r.Readers != 1 {
			t.Error(predicate, r)
		}
	}
	var policy []string
	for i := 0; i < 65; i++ {
		name := fmt.Sprintf("bit%d", i)
		policy = append(policy, strings.NewReplacer("Some.Key", name, "sid:3;", fmt.Sprintf("sid:%d;", 100+i)).Replace(set),
			strings.NewReplacer("Some.Key", name, "sid:4;", fmt.Sprintf("sid:%d;", 200+i)).Replace(get))
	}
	if _, r := run(policy...); r.Bits != 64 || r.Setters != 64 || r.Readers != 64 || r.Unsupported != 2 {
		t.Fatal(r)
	}
}

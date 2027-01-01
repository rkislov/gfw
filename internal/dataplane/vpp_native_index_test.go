package dataplane

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/shadowips"
)

func TestVPPACLIndex(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	bin := filepath.Join(t.TempDir(), "acl-index-test")
	cmd := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
		"-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-O1", "-I../../deploy/vpp",
		"../../scripts/qualification/dataplane/shadow/acl-index-test.c", "-o", bin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), bin).CombinedOutput(); err != nil {
		t.Fatalf("execute: %v\n%s", err, out)
	}
}

func TestNativeIndexes(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	dir := t.TempDir()
	var input strings.Builder
	for i, rule := range []string{
		"dotprefix; content:\".bad.example\"; nocase; endswith;",
		"content:\"Example\"; startswith; bsize:9;",
		"content:\"example\"; nocase; startswith; endswith;",
		"content:\"word\";",
		"content:\"bad.example\"; startswith; endswith;",
	} {
		fmt.Fprintf(&input, "alert dns $HOME_NET any -> any any (msg:\"test\"; dns.query; %s sid:%d; rev:1;)\n", rule, i+1)
	}
	dns, s, err := shadowips.DNSCandidates(strings.NewReader(input.String()), netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || s.Indexed != 5 {
		t.Fatal(s, err)
	}
	filtered, fs, err := shadowips.DNSCandidates(strings.NewReader(`alert dns $HOME_NET any -> $EXTERNAL_NET any (msg:"lab"; dns.query; content:".example"; nocase; endswith; content:!"safe.example"; depth:12; nocase; content:!".zone.example"; endswith; sid:501; rev:1;)
alert dns $HOME_NET any -> any any (msg:"suffix"; dns.query; content:".example"; nocase; isdataat:!1,relative; sid:502; rev:1;)
`), netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || fs.Indexed != 2 {
		t.Fatal(fs, err)
	}
	tls, ts, err := shadowips.TLSCandidates(strings.NewReader(
		`alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"one"; flow:established,to_server; tls.sni; dotprefix; content:".bad.example"; nocase; endswith; sid:15; rev:1;)
alert tls $HOME_NET any -> any any (msg:"two"; flow:established,to_server; tls.sni; content:"Bad.example"; bsize:11; sid:14; rev:1;)`),
		netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || ts.Indexed != 2 {
		t.Fatal(ts, err)
	}
	const webRules = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"uri one"; flow:established,to_server; http.uri; content:"left"; nocase; content:"right"; distance:1; sid:31; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"one"; flow:established,to_server; http.host; dotprefix; content:".bad.example"; endswith; sid:17; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"uri two"; flow:established,to_server; http.uri; content:"right"; content:"left"; nocase; sid:11; rev:1;)
alert http $HOME_NET any -> any any (msg:"two"; flow:established,to_server; http.host; content:"bad.example"; bsize:11; sid:16; rev:1;)
alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"uri three"; flow:established,to_server; http.uri; content:"left"; nocase; content:"right"; distance:0; sid:51; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"spacing"; flow:established,to_server; http.uri; content:"/"; pcre:"/left\s+right/i"; sid:52; rev:1;)`
	host, hs, err := shadowips.HTTPCandidates(strings.NewReader(webRules),
		netip.MustParsePrefix("192.0.2.0/24"), 8)
	if err != nil || hs.Indexed != 2 {
		t.Fatal(hs, err)
	}
	uri, us, err := shadowips.URICandidates(strings.NewReader(webRules), netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || us.Hosts != 2 || us.URIs != 4 || us.Unsupported != 0 {
		t.Fatal(us, err)
	}
	const requestRules = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"except"; flow:established,to_server; http.host; content:".example"; endswith; content:!"ok.example"; depth:10; endswith; sid:900; rev:1;)
alert http $EXTERNAL_NET any -> any any (msg:"original"; flow:established,to_server; http.request_line; content:"Trace"; nocase; sid:901; rev:1;)
alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"only normalized"; flow:established,to_server; http.uri; content:"/Trace"; sid:902; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"length"; flow:established,to_server; http.uri; bsize:>6; content:"/Trace"; sid:903; rev:1;)
alert http $HTTP_SERVERS any -> $EXTERNAL_NET any (msg:"hex"; flow:established,to_server; http.uri; content:"/items|3f 78 3d|"; sid:904; rev:1;)`
	lab := netip.MustParsePrefix("192.0.2.0/24")
	hostA, hs, err := shadowips.HTTPCandidates(strings.NewReader(requestRules), lab, 8)
	if err != nil || hs.Indexed != 1 {
		t.Fatal(hs, err)
	}
	uriA, us, err := shadowips.URICandidates(strings.NewReader(requestRules), lab)
	if err != nil || us.Hosts != 1 || us.URIs != 4 || us.Unsupported != 0 {
		t.Fatal(us, err)
	}
	const compound = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"window"; flow:established,to_server; http.uri; content:"/"; content:".dat"; distance:1; within:8; endswith; pcre:"/\/[a-z]{1,9}\.dat$/"; http.header; content:!"Omit"; http.host; content:!".skip.invalid"; endswith; sid:905; rev:1;)`
	windowRules := strings.Split(requestRules, "\n")[0] + "\n" + compound
	hostB, hs, err := shadowips.HTTPCandidates(strings.NewReader(windowRules), lab, 8)
	if err != nil || hs.Indexed != 1 {
		t.Fatal(hs, err)
	}
	uriB, us, err := shadowips.URICandidates(strings.NewReader(windowRules), lab)
	if err != nil || us.Hosts != 1 || us.URIs != 1 || us.Unsupported != 0 || string(uriB[:4]) != "GFUB" {
		t.Fatal(us, err)
	}
	const simple = `alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"stream"; flow:established,to_server; content:"BlueLamp"; nocase; sid:17; rev:1;)`
	webPolicy := windowRules + "\n" + simple + "\n" + strings.NewReplacer("BlueLamp", "Lamp", "sid:17", "sid:18").Replace(simple)
	hostC, _, err := shadowips.HTTPCandidates(strings.NewReader(webPolicy), lab, 8)
	if err != nil {
		t.Fatal(err)
	}
	uriC, wc, err := shadowips.WebCandidates(strings.NewReader(webPolicy), lab)
	if err != nil || wc.Stream != 2 || wc.Unsupported != 0 {
		t.Fatal(wc, err)
	}
	flowPolicy := webPolicy + `
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"reply"; flow:established,to_client; flowbits:isset,A; http.stat_code; content:"200"; file.data; content:"lamp"; nocase; sid:20; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"set"; flow:established,to_server; flowbits:set,A; http.uri; content:"/unit"; sid:21; rev:1;)`
	hostD, _, err := shadowips.HTTPCandidates(strings.NewReader(flowPolicy), lab, 8)
	if err != nil {
		t.Fatal(err)
	}
	uriD, wd, err := shadowips.FlowCandidates(strings.NewReader(flowPolicy), lab)
	if err != nil || wd.Readers != 1 || wd.Setters != 1 || wd.Unsupported != 0 {
		t.Fatal(wd, err)
	}
	sha := strings.Repeat("ab", 32)
	ioc, err := shadowips.CompileIOC(shadowips.Indicators{
		Action:  "log",
		IP:      &feed.Filter{SHA256: sha, Values: []string{"192.0.2.0/24", "192.0.2.128/25", "2001:db8:1::/48", "2001:db8:1::2/128"}, Exceptions: []string{"192.0.2.131/32", "2001:db8:1:1::/64"}},
		Domains: &feed.Filter{SHA256: sha, Values: []string{"bad.example", "more.bad.example"}, Exceptions: []string{"safe.bad.example", "*.more.bad.example"}},
		Files:   []feed.FileIndicator{{Algorithm: "sha256", Hash: sha}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rx, err := shadowips.CompileExpressions([]shadowips.Expression{
		{SID: 1, Pattern: "^(abc|def)[0-9]{2}$"},
		{SID: 2, Pattern: "(?i)bc[0-9]+"},
		{SID: 3, Pattern: "ab.*7$"},
		{SID: 4, Pattern: "b(c|d)?[0-9]"},
		{SID: 5, Pattern: "\\x00\\xff"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"dns": dns, "filtered": filtered, "tls": tls, "host": host, "ioc": ioc, "rx": rx, "uri": uri, "hostA": hostA, "uriA": uriA, "hostB": hostB, "uriB": uriB, "hostC": hostC, "uriC": uriC, "uriD": uriD, "hostD": hostD} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "check")
	cmd := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
		"-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-O1", "-I../../deploy/vpp",
		"../../scripts/qualification/dataplane/shadow/native-index-test.c", "-o", bin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	cmd = exec.CommandContext(t.Context(), bin)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("execute: %v\n%s", err, out)
	}
}

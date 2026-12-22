package ids

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestETImportAndSplit(t *testing.T) {
	var b bytes.Buffer
	zip := gzip.NewWriter(&b)
	w := tar.NewWriter(zip)
	for path, data := range map[string]string{
		"rules/emerging-test.rules": "# alert ignored\nalert icmp any any -> any any (sid:1234;)\npass udp any any -> any any (sid:1235;)\nalert http any any -> any any (lua:test; sid:1236;)\n",
		"rules/other.rules":         "alert tcp any any -> any any (sid:1237;)\n",
		"../rules/traversal.rules":  "alert tcp any any -> any any (sid:1238;)\n",
	} {
		if e := w.WriteHeader(&tar.Header{Name: path, Mode: 0600, Size: int64(len(data))}); e != nil {
			t.Fatal(e)
		}
		if _, e := w.Write([]byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := zip.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := ParseET("et-open", b.Bytes()[:b.Len()-3]); e == nil {
		t.Fatal("accepted truncated data")
	}
	cat, e := ParseET("et-open", b.Bytes())
	if e != nil || len(cat.Counts) != 2 || cat.Skipped != 2 {
		t.Fatal(cat, e)
	}
	if _, e = cat.Pin(map[string]string{"missing": "alert"}); e == nil {
		t.Fatal("missing category")
	}
	sub, e := cat.Pin(map[string]string{"emerging-test": "drop"})
	if e != nil || sub.Count != 1 {
		t.Fatal(e)
	}
	c := Config{Enabled: true, Mode: "ips", FailurePolicy: "closed", Interfaces: []string{"wan0", "lan0"}, Passive: []string{"lan0"}, ET: sub, HomeNet: []string{"10.0.0.0/8"}, Rules: " drop udp any any -> any any (sid:9000;)"}
	if e = Validate(c); e != nil {
		t.Fatal(e)
	}
	ip, pass := c.split()
	for _, tc := range []struct {
		config       Config
		name, action string
	}{{ip, "wan0", "drop"}, {pass, "lan0", "alert"}} {
		if e = Validate(tc.config); e != nil {
			t.Fatal(e)
		}
		rules, e := tc.config.ET.render(tc.config.Inline(), tc.config.Rules)
		if e != nil || len(tc.config.Interfaces) != 1 || tc.config.Interfaces[0] != tc.name || !strings.HasPrefix(rules, tc.action+" icmp") || !strings.HasPrefix(strings.TrimSpace(tc.config.Rules), tc.action+" udp") {
			t.Fatal(e, tc, rules)
		}
	}
	if _, e = sub.render(true, "alert icmp any any -> any any (sid:1234;)"); e == nil {
		t.Fatal("local SID conflict")
	}
	for _, invalid := range [][]string{{"other"}, {"wan0", "lan0"}, {"wan0", "wan0"}} {
		c.Passive = invalid
		if Validate(c) == nil {
			t.Fatal(invalid)
		}
	}
}

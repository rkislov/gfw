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

func TestETFlowbitClosure(t *testing.T) {
	cat := Catalog{Source: "et-open", rules: map[string][]etRule{
		"policy": {{1, `alert tcp any any -> any any (msg:"quoted; flowbits:isset,fake;"; flowbits:isset,a|b; sid:1;)`}},
		"other": {
			{2, `alert tcp any any -> any any (flowbits:set,a; flowbits:isset,c; sid:2;)`},
			{3, `alert tcp any any -> any any (flowbits:set,b; flowbits:set,a; flowbits:noalert; sid:3;)`},
			{4, `alert tcp any any -> any any (flowbits:toggle,c; flowbits:isnotset,a; sid:4;)`},
			{5, `alert tcp any any -> any any (flowbits:set,unused; sid:5;)`},
		},
	}}
	actions := map[string]string{"policy": "drop"}
	s, err := cat.Pin(actions)
	if err != nil {
		t.Fatal(err)
	}
	if s.Count != 4 || s.Dependencies == nil || *s.Dependencies != 3 || len(s.Categories) != 1 {
		t.Fatal("wrong selection")
	}
	rules, err := s.render(true, "")
	if err != nil || !strings.HasPrefix(rules, "drop tcp") || strings.Count(rules, "drop tcp") != 1 || strings.Count(rules, "flowbits:noalert;") != 3 || strings.Contains(rules, "sid:5;") {
		t.Fatal(err, rules)
	}
	if _, err = s.render(false, "alert tcp any any -> any any (sid:2;)"); err == nil {
		t.Fatal("duplicate local SID accepted")
	}
	again, err := cat.Pin(actions)
	if err != nil || !bytes.Equal(s.Packed, again.Packed) {
		t.Fatal("unstable dependency order", err)
	}
	delete(cat.rules, "other")
	if _, err = cat.Pin(actions); err == nil {
		t.Fatal("missing setter accepted")
	}
}

func TestETFlowbitsKeepSelectedPolicy(t *testing.T) {
	cat := Catalog{Source: "et-open", rules: map[string][]etRule{
		"one":   {{1, `alert tcp any any -> any any (flowbits:isset,one; sid:1;)`}},
		"two":   {{2, `alert tcp any any -> any any (flowbits:set,one; sid:2;)`}},
		"three": {{3, `alert tcp any any -> any any (flowbits:set,one; sid:3;)`}},
	}}
	s, err := cat.Pin(map[string]string{"one": "alert", "two": "drop"})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := s.render(true, "")
	if err != nil || s.Count != 2 || *s.Dependencies != 0 || !strings.Contains(rules, "drop tcp") || strings.Contains(rules, "noalert") {
		t.Fatal(err, rules)
	}
}

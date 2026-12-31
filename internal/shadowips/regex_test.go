package shadowips

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"regexp"
	"testing"
)

func TestExpressions(t *testing.T) {
	patterns := []string{
		"a", "^(abc|def)[0-9]{2}$", "(?i)bc[0-9]+", "ab.*7$", "b(c|d)?[0-9]", "a.*b", "^foo$",
		"a[^b]{1,3}a", "(a|ba)+[0-9]?", "(?s:a.b)", "[0-9]{2,3}", "[0-9]+x$", "^([0-9a-f]{8}[.]){2}audit[.]example$",
	}
	// This is a separate machine from the DNS profile.
	var rules []Expression
	var std []*regexp.Regexp
	for i, p := range patterns {
		rules = append(rules, Expression{SID: uint32(i + 1), Pattern: p})
		std = append(std, regexp.MustCompile(p))
	}
	b, err := CompileExpressions(rules)
	if err != nil {
		t.Fatal(err)
	}
	cols := int(binary.BigEndian.Uint32(b[12:]))
	dict := b[16+4*len(rules):]
	rows := dict[256:]
	check := func(s string) {
		t.Helper()
		var got, want uint64
		width := 16 + 2*cols
		row := rows
		for i := range s {
			state := int(binary.BigEndian.Uint16(row[16+2*int(dict[s[i]]):]))
			row = rows[state*width:]
			got |= binary.BigEndian.Uint64(row)
		}
		got |= binary.BigEndian.Uint64(row[8:])
		for i, re := range std {
			if re.MatchString(s) {
				want |= 1 << i
			}
		}
		if got != want {
			t.Fatalf("%q: %b want %b", s, got, want)
		}
	}
	for _, s := range []string{"", "foo", "abc27", "a\nb", "xbc567", "1bbbc357", "bbaaa12x", "abacab", "abcdef01.0123abaa.audit.example"} {
		check(s)
	}
	rnd := rand.New(rand.NewSource(17))
	const alphabet = "abBcdefx907.\n"
	for i := 0; i < 2000; i++ {
		v := make([]byte, rnd.Intn(80))
		for j := range v {
			v[j] = alphabet[rnd.Intn(len(alphabet))]
		}
		check(string(v))
	}
}
func TestRejectExpressions(t *testing.T) {
	for i, s := range []string{"", "a*", "^$", "a|", "(?=a)b", "a\\1", "\\btest", "x{1001}", "a[ab]{15}b"} {
		if b, err := CompileExpressions([]Expression{{1, s}}); err == nil || b != nil {
			t.Fatalf("%d: %s accepted", i, s)
		}
	}
	var a []Expression
	for i := 0; i < 64; i++ {
		a = append(a, Expression{uint32(i + 1), fmt.Sprintf("a%02d", i)})
	}
	if _, err := CompileExpressions(a); err != nil {
		t.Fatal(err)
	}
	a[2].SID = 1
	if _, err := CompileExpressions(a); err == nil {
		t.Fatal("duplicate ID")
	}
}

package feed

import (
	"strings"
	"testing"
)

func TestDomainMasks(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, v := range []string{"*", "*.org", "*.*.example.org", "host*.example.org", "bad.*.example", "**.example.org", "*.192.0.2.1"} {
		if _, err := NewFilter("domain", hash, []byte("example.org\n"), []string{v}); err == nil {
			t.Errorf("invalid mask %q", v)
		}
	}
	if _, err := NewFilter("domain", hash, []byte("*.example.org\n"), nil); err == nil {
		t.Fatal("wildcard allowed in feed")
	}
	f, err := NewFilter("domain", hash, []byte("example.org\n"), []string{"*.Пример.РФ."})
	if err != nil || f.Exceptions[0] != "*.xn--e1afmkfd.xn--p1ai" {
		t.Fatal(f, err)
	}
}

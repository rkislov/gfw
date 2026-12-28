package l7

import (
	"golang.org/x/crypto/cryptobyte"
	"testing"
)

func TestVisibleHost(t *testing.T) {
	for _, host := range []string{"MAX.ru.:443", "app.Max.RU"} {
		h, more := visibleHost([]byte("GET / HTTP/1.1\r\nhOsT: " + host + "\r\n\r\n"))
		if more || h != "max.ru" && h != "app.max.ru" {
			t.Fatal(host, h)
		}
	}
	for _, host := range []string{"max.ru:abc", "max.ru\r\nHost: max.ru", "max.ru..", "*.max.ru", "192.0.2.1"} {
		h, _ := visibleHost([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
		if h != "" {
			t.Fatal(h)
		}
	}
	for _, ech := range []bool{false, true} {
		var b cryptobyte.Builder
		b.AddUint8(1)
		b.AddUint24LengthPrefixed(func(h *cryptobyte.Builder) {
			h.AddBytes(make([]byte, 34))
			h.AddUint8(0)
			h.AddUint16(2)
			h.AddUint16(0x1301)
			h.AddUint8(1)
			h.AddUint8(0)
			h.AddUint16LengthPrefixed(func(e *cryptobyte.Builder) {
				e.AddUint16(0)
				e.AddUint16LengthPrefixed(func(d *cryptobyte.Builder) {
					d.AddUint16LengthPrefixed(func(n *cryptobyte.Builder) {
						n.AddUint8(0)
						n.AddUint16LengthPrefixed(func(s *cryptobyte.Builder) { s.AddBytes([]byte("Max.ru")) })
					})
				})
				if ech {
					e.AddUint16(0xfe0d)
					e.AddUint16(0)
				}
			})
		})
		got := helloHost(b.BytesOrPanic())
		if ech && got != "" || !ech && got != "max.ru" {
			t.Fatal(got, ech)
		}
	}
}

func TestHostGroupOrder(t *testing.T) {
	a := Group{Name: "MAX", Apps: []string{"GFWMAX"}, HostSuffixes: []string{"Max.Ru."}, Action: "drop"}
	b := Group{Name: "TLS", Apps: []string{"TLS"}, Action: "allow"}
	p := Policy{Groups: []Group{a, b}, Unknown: "log"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := prepare(Binding{Policy: &p})
	for h, want := range map[string]string{"max.ru": "drop", "a.max.ru": "drop", "notmax.ru": "allow", "max.ru.example": "allow", "": "allow"} {
		c := Class{App: "TLS"}
		if d.decideHost(&c, h).action != want {
			t.Fatal(h)
		}
	}
	p.Groups = []Group{b, a}
	c := Class{App: "TLS"}
	if prepare(Binding{Policy: &p}).decideHost(&c, "max.ru").action != "allow" {
		t.Fatal("order")
	}
	for _, bad := range [][]string{{""}, {"com"}, {"max.ru", "MAX.ru."}, {"*.ru"}, {"foo..com"}, {"127.0.0.1"}, {"max.ru:80"}} {
		if ValidHosts(bad, a.Apps, nil) {
			t.Fatal(bad)
		}
	}
}

func BenchmarkHTTPHost(b *testing.B) {
	packet := []byte("GET /index HTTP/1.1\r\nHost: www.example.org:443\r\nAccept: */*\r\nCookie: abc\r\n\r\n")
	b.ReportAllocs()
	for b.Loop() {
		if v, _ := visibleHost(packet); v != "www.example.org" {
			b.Fatal(v)
		}
	}
}

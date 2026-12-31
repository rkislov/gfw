package dataplane

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
)

func TestCompileVPPL7Wire(t *testing.T) {
	bindings := []VPPBinding{
		{Side: "lan", Rule: "A_1-2", Policy: l7.Policy{Unknown: "drop", Groups: []l7.Group{
			{Name: "Я", Action: "allow", Apps: []string{"TLS", "HTTP"}, Categories: []string{"Web"}},
			{Name: "log", Action: "log", Categories: []string{"Social"}},
			{Name: "deny", Action: "drop", Apps: []string{"DNS"}},
		}}},
		{Side: "wan", Rule: "A_1-2", Policy: l7.Policy{Unknown: "log"}},
	}
	got, err := CompileVPPL7(bindings)
	if err != nil {
		t.Fatal(err)
	}
	const want = "GFWL7001\x00\x02" +
		"\x01\x03\x03\x05A_1-2" +
		"\x01\x02Я\x00\x02\x03TLS\x04HTTP\x00\x01\x03Web" +
		"\x02\x03log\x00\x00\x00\x01\x06Social" +
		"\x03\x04deny\x00\x01\x03DNS\x00\x00" +
		"\x00\x02\x00\x05A_1-2"
	if string(got) != want {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestCompileVPPL7Reject(t *testing.T) {
	for name, change := range map[string]func(*VPPBinding, *l7.Group){
		"side":            func(b *VPPBinding, _ *l7.Group) { b.Side = "WAN" },
		"empty ID":        func(b *VPPBinding, _ *l7.Group) { b.Rule = "" },
		"unsafe ID":       func(b *VPPBinding, _ *l7.Group) { b.Rule = "a/b" },
		"long ID":         func(b *VPPBinding, _ *l7.Group) { b.Rule = strings.Repeat("x", 64) },
		"unknown":         func(b *VPPBinding, _ *l7.Group) { b.Policy.Unknown = "allow" },
		"exceptions":      func(b *VPPBinding, _ *l7.Group) { b.Policy.Except = []string{"10.0.0.0/8"} },
		"host suffix":     func(_ *VPPBinding, g *l7.Group) { g.HostSuffixes = []string{"example.org"} },
		"qos":             func(_ *VPPBinding, g *l7.Group) { g.QoS = 2 },
		"sdwan":           func(_ *VPPBinding, g *l7.Group) { g.SDWAN = true },
		"limit":           func(_ *VPPBinding, g *l7.Group) { g.Action, g.Mbps = "limit", 1 },
		"invalid app":     func(_ *VPPBinding, g *l7.Group) { g.Apps = []string{"unknown"} },
		"many categories": func(_ *VPPBinding, g *l7.Group) { g.Categories = make([]string, 257) },
		"long UTF-8":      func(_ *VPPBinding, g *l7.Group) { g.Name = strings.Repeat("я", 30) },
		"invalid UTF-8":   func(_ *VPPBinding, g *l7.Group) { g.Name = "a\xff" },
		"pipe":            func(_ *VPPBinding, g *l7.Group) { g.Name = "a|b" },
		"control":         func(_ *VPPBinding, g *l7.Group) { g.Name = "a\tb" },
		"unicode control": func(_ *VPPBinding, g *l7.Group) { g.Name = "g\u0085h" },
		"duplicate name":  func(b *VPPBinding, g *l7.Group) { b.Policy.Groups = append(b.Policy.Groups, *g) },
		"duplicate key":   func(b *VPPBinding, _ *l7.Group) { b.Rule = "first" },
	} {
		t.Run(name, func(t *testing.T) {
			first := VPPBinding{Side: "wan", Rule: "first", Policy: l7.Policy{Unknown: "log"}}
			next := VPPBinding{Side: "wan", Rule: "second", Policy: l7.Policy{Unknown: "log", Groups: []l7.Group{
				{Name: "group", Action: "log", Apps: []string{"DNS"}},
			}}}
			change(&next, &next.Policy.Groups[0])
			if got, err := CompileVPPL7([]VPPBinding{first, next}); err == nil || got != nil {
				t.Fatalf("got %d bytes, err %v", len(got), err)
			}
		})
	}
}

func TestCompileVPPL7BindingBounds(t *testing.T) {
	bs := make([]VPPBinding, 129)
	for i := range bs {
		bs[i] = VPPBinding{Side: "wan", Rule: fmt.Sprintf("%063d", i), Policy: l7.Policy{Unknown: "log"}}
	}
	bs[0].Policy.Groups = []l7.Group{{Name: strings.Repeat("я", 29) + "x", Apps: []string{"TLS"}, Action: "log"}}
	if data, err := CompileVPPL7(bs[:128]); err != nil || len(data) < 10 || string(data[8:10]) != "\x00\x80" {
		t.Fatalf("got %d bytes, err %v", len(data), err)
	}
	for _, bad := range [][]VPPBinding{nil, bs} {
		if data, err := CompileVPPL7(bad); data != nil || err == nil {
			t.Fatalf("accepted %d bindings", len(bad))
		}
	}
}

func TestCompileVPPL7ImageLimit(t *testing.T) {
	// 128 groups of 512 strings at 64 wire bytes each make 4 MiB.
	// Shorten two tokens to offset every group's 8-byte header.
	names := make([]string, 256)
	for i := range names {
		names[i] = fmt.Sprintf("%063d", i)
	}
	names[0] = names[0][:59]
	bs := make([]VPPBinding, 4)
	for i := range bs {
		bs[i] = VPPBinding{Side: "wan", Rule: fmt.Sprintf("%02d", i), Policy: l7.Policy{Unknown: "drop"}}
		for j := range 32 {
			g := l7.Group{Name: fmt.Sprintf("%02d", j), Action: "allow", Apps: names, Categories: names}
			bs[i].Policy.Groups = append(bs[i].Policy.Groups, g)
		}
	}
	// The file and four binding headers require another 10 + 4*6 bytes.
	first := append([]string(nil), names...)
	first[1] = first[1][:63-34]
	bs[0].Policy.Groups[0].Apps = first
	got, err := CompileVPPL7(bs)
	if err != nil || len(got) != 4<<20 || string(got[20:22]) != "\x01\x00" {
		t.Fatalf("got %d bytes, err %v", len(got), err)
	}
	first[1] += "x"
	if got, err = CompileVPPL7(bs); err == nil || got != nil {
		t.Fatalf("accepted oversize image (%d bytes)", len(got))
	}
}

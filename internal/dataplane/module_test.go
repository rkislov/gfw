package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
)

func TestAFPacketL7Image(t *testing.T) {
	c := packetFixture()
	base, err := Compile(c)
	if err != nil || base.L7Image() != nil {
		t.Fatal("baseline", err)
	}
	// The fixture shares the same DNS rule slice on both sides.
	profile := &l7.Policy{Unknown: "drop", Groups: []l7.Group{
		{Name: "DNS", Apps: []string{"DNS"}, Action: "allow"},
	}}
	c.Inline.LAN.Rules[0].L7 = profile
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	want, err := CompileVPPL7([]VPPBinding{
		{Side: "lan", Rule: "echo", Policy: *profile},
		{Side: "wan", Rule: "echo", Policy: *profile},
	})
	if err != nil || !bytes.Equal(p.L7Image(), want) {
		t.Fatalf("both legs required, got %x: %v", p.L7Image(), err)
	}
	for i, leg := range []EgressRules{c.Inline.LAN, c.Inline.WAN} {
		if leg.Rules[0].L7 != profile || !bytes.Equal(p.Bindings[i].AuditImage(), base.Bindings[i].AuditImage()) {
			t.Fatal("source policy or ordered ACL modified", i)
		}
	}
	p.L7Image()[0] = 0
	profile.Groups[0].Name = "modified"
	if !bytes.Equal(p.L7Image(), want) {
		t.Fatal("compiled image is mutable")
	}
	c.Inline.LAN.Rules = slices.Clone(c.Inline.LAN.Rules)
	c.Inline.LAN.Rules[0].L7 = nil
	c.Inline.WAN.Rules[0].Protocol = "tcp"
	p, err = Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	want, err = CompileVPPL7([]VPPBinding{{Side: "wan", Rule: "echo", Policy: *profile}})
	if err != nil || !bytes.Equal(p.L7Image(), want) {
		t.Fatalf("unexpected WAN-only image %x: %v", p.L7Image(), err)
	}
}

func TestAFPacketL7Reject(t *testing.T) {
	for name, modify := range map[string]func(*policy.Rule){
		"drop":    func(r *policy.Rule) { r.Action = "drop" },
		"any":     func(r *policy.Rule) { r.Protocol, r.DestinationPort = "any", 0 },
		"icmp":    func(r *policy.Rule) { r.Protocol, r.DestinationPort = "icmp", 0 },
		"fast":    func(r *policy.Rule) { r.FastPath = true },
		"gateway": func(r *policy.Rule) { r.Gateway = "route" },
		"except":  func(r *policy.Rule) { r.L7.Except = []string{"192.0.2.0/24"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := packetFixture()
			c.Inline.WAN.Rules = slices.Clone(c.Inline.WAN.Rules)
			r := &c.Inline.WAN.Rules[0]
			r.L7 = &l7.Policy{Unknown: "log"}
			modify(r)
			if p, err := Compile(c); err == nil || p.L7Image() != nil || p.Startup != "" || r.L7 == nil {
				t.Fatal("unsupported policy accepted, partially compiled or mutated", err)
			}
		})
	}
	c := fabricFixture()
	c.Inline.WAN.Rules[0].L7 = &l7.Policy{Unknown: "log"}
	if _, err := Compile(c); err == nil {
		t.Fatal("L7 must not be stripped on DPDK")
	}
	if _, err := CompileEgress(c.Inline.WAN); err == nil {
		t.Fatal("L7 must not be stripped in the standalone ACL compiler")
	}
}

func TestModuleL7Digest(t *testing.T) {
	c := packetFixture()
	base, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Inline.LAN.Rules[0].L7 = &l7.Policy{Unknown: "drop"}
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	state := expectedModule(p)
	digest := fmt.Sprintf("GFW L7 %x", sha256.Sum256(p.L7Image()))
	if state.l7 != digest || expectedModule(base).l7 != "" {
		t.Fatal(state)
	}
	responses := map[string]string{"show gfw audit": state.counts, "show gfw audit images": state.images}
	query := func(_ context.Context, cmd string) (string, error) {
		out, ok := responses[cmd]
		if !ok {
			return "", fmt.Errorf("unknown command %q", cmd)
		}
		return out, nil
	}
	if err := expectedModule(base).check(t.Context(), query); err != nil {
		t.Fatal("L7 not required for old plugin", err)
	}
	if state.check(t.Context(), query) == nil {
		t.Fatal("missing L7 accepted")
	}
	dir := t.TempDir()
	path := dir + "/policy-l7"
	for _, reply := range []string{"", strings.ToUpper(digest), digest + " extra", digest} {
		responses["show gfw l7"] = reply
		if err := state.check(t.Context(), query); (err == nil) != (reply == digest) {
			t.Fatal("monitor accepted wrong reply", reply, err)
		}
		send := func(_ context.Context, cmd string) (string, error) {
			image, err := os.ReadFile(path)
			if cmd != "gfw l7-load" || err != nil || !bytes.Equal(image, p.L7Image()) {
				t.Fatal(cmd, err, image)
			}
			return reply, nil
		}
		err := loadModuleImage(t.Context(), dir, "l7", p.L7Image(), "gfw l7-load", digest, send)
		if (err == nil) != (reply == digest) {
			t.Fatal("load accepted wrong reply", reply, err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatal("temporary files remain", files, err)
		}
	}
}

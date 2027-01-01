package dataplane

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
)

func TestVPPHostShadow(t *testing.T) {
	b := VPPBinding{Side: "wan", Rule: "web", Policy: l7.Policy{Unknown: "drop", Groups: []l7.Group{
		{Name: "Группа", Apps: []string{"GFWMAX"}, HostSuffixes: []string{"Max.RU."}, Action: "drop"},
		{Name: "later", Apps: []string{"Override"}, HostSuffixes: []string{"api.max.ru"}, Action: "allow"},
		{Name: "mail", Apps: []string{"GFWMailRu"}, HostSuffixes: []string{"mail.ru", "imgsmail.ru"}, Action: "log"},
	}}}
	if _, err := CompileVPPL7([]VPPBinding{b}); err == nil {
		t.Fatal("host policy accepted as enforcement")
	}
	if _, err := CompileVPPHostShadow(b, 0); err == nil {
		t.Fatal("missing revision")
	}
	for _, alter := range []func(*VPPBinding){
		func(b *VPPBinding) { b.Rule = "bad id" },
		func(b *VPPBinding) { b.Side = "lan" },
		func(b *VPPBinding) { b.Policy.Except = []string{"192.0.2.0/24"} },
		func(b *VPPBinding) { b.Policy.Groups[1].HostSuffixes = nil },
		func(b *VPPBinding) { b.Policy.Groups[1].SDWAN = true },
		func(b *VPPBinding) { b.Policy.Groups[1].QoS = 5 },
		func(b *VPPBinding) { b.Policy.Groups[1].HostSuffixes = []string{"a.ru", "A.RU."} },
		func(b *VPPBinding) { b.Policy.Groups[1].Action = "limit"; b.Policy.Groups[1].Mbps = 12 },
	} {
		dup := b
		dup.Policy.Groups = append([]l7.Group(nil), b.Policy.Groups...)
		alter(&dup)
		if img, err := CompileVPPHostShadow(dup, 215); err == nil || img != nil {
			t.Fatal("unsupported policy compiled")
		}
	}
	image, err := CompileVPPHostShadow(b, 215)
	if err != nil {
		t.Fatal(err)
	}
	verifyVPPHostImage(t, image)
}

func TestVPPMixedShadow(t *testing.T) {
	b := VPPBinding{Side: "wan", Rule: "mixed", Policy: l7.Policy{Unknown: "drop", Groups: []l7.Group{
		{Name: "private", Apps: []string{"Internal"}, HostSuffixes: []string{"api.github.com"}, Action: "log"},
		{Name: "media", Apps: []string{"YouTube"}, Categories: []string{"media"}, Action: "drop"},
		{Name: "docs", Apps: []string{"googledocs", "GoogleHangoutDuo"}, Action: "allow"},
		{Name: "work", Categories: []string{"Collaborative"}, Action: "log"},
		{Name: "browser", Apps: []string{"HTTP"}, Action: "drop"},
		{Name: "late", Apps: []string{"Override"}, HostSuffixes: []string{"youtube.com"}, Action: "allow"},
	}}}
	if _, err := CompileVPPHostShadow(b, 216); err == nil {
		t.Fatal("mixed selectors in host-only image")
	}
	if _, err := CompileVPPL7([]VPPBinding{b}); err == nil {
		t.Fatal("accepted as enforcement")
	}
	image, err := CompileVPPMixedShadow(b, 216)
	if err != nil {
		t.Fatal(err)
	}
	verifyVPPHostImage(t, image)
	for _, groups := range [][]l7.Group{b.Policy.Groups[:1], b.Policy.Groups[1:4]} {
		sub := b
		sub.Policy.Groups = groups
		if _, err := CompileVPPMixedShadow(sub, 216); err == nil {
			t.Fatal("missing host or app groups")
		}
	}
}

func verifyVPPHostImage(t *testing.T, image []byte) {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("requires dlfcn.h")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires C11")
	}
	bin := filepath.Join(t.TempDir(), "host")
	cmd := exec.CommandContext(t.Context(), cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-I../../deploy/vpp", "../../scripts/qualification/dataplane/shadow/host-policy-test.c", "-o", bin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	cmd = exec.CommandContext(t.Context(), bin)
	cmd.Stdin = bytes.NewReader(image)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("C domain matcher: %v %s", err, out)
	}
}

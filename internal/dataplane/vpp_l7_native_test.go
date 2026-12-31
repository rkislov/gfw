package dataplane

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rkislov/gfw/internal/l7"
)

// TestVPPL7Native passes the actual compiler output to the production C
// loader and packet path. Only the nDPI ABI and the VPP ACL callback are fake.
func TestVPPL7Native(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires POSIX dlfcn.h")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	const headers = "../../deploy/vpp"
	const harness = "../../scripts/qualification/dataplane/ndpi/l7_test.c"
	// Record external source dependencies in the Go test cache.
	for _, file := range []string{harness, headers + "/gfw_l7.h", headers + "/gfw_ndpi.h"} {
		if _, err := os.Stat(file); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(t.TempDir(), "l7")
	build := exec.CommandContext(t.Context(), cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror",
		"-O2", "-I"+headers, harness, "-o", bin)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile nDPI harness: %v\n%s", err, out)
	}
	bindings := []VPPBinding{
		{Side: "wan", Rule: "web_1", Policy: l7.Policy{Unknown: "drop", Groups: []l7.Group{
			{Name: "Блок", Apps: []string{"tLs"}, Action: "drop"},
			{Name: "video", Categories: []string{"MEDIA"}, Action: "log"},
			{Name: "allow", Apps: []string{"YouTube"}, Action: "allow"},
			{Name: "later", Apps: []string{"YouTube", "TLS"}, Action: "drop"},
		}}},
		{Side: "lan", Rule: "web_1", Policy: l7.Policy{Unknown: "log", Groups: []l7.Group{
			{Name: "reply", Apps: []string{"youtube"}, Action: "allow"},
		}}},
	}
	for _, mode := range []string{"normal", "unknown-id", "missing-lan"} {
		t.Run(mode, func(t *testing.T) {
			policy := append([]VPPBinding(nil), bindings...)
			if mode == "unknown-id" {
				policy[1].Rule = "other"
			}
			image, err := CompileVPPL7(policy)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), bin, mode)
			cmd.Stdin = bytes.NewReader(image)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("native L7: %v\n%s", err, out)
			}
		})
	}
}

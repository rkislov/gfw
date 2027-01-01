package dataplane

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestVPPPair(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	bin := filepath.Join(t.TempDir(), "pair")
	cmd := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
		"-pthread", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-O2",
		"-I../../deploy/vpp", "../../scripts/qualification/dataplane/shadow/pair-test.c", "-o", bin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, bin).CombinedOutput(); err != nil {
		t.Fatalf("execute: %v (%v)\n%s", err, ctx.Err(), out)
	}
}

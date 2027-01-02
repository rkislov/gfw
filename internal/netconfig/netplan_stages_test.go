package netconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetplanStages(t *testing.T) {
	dir := t.TempDir()
	lib := t.TempDir()
	entry := filepath.Join(dir, "netplan")
	put := func(path, code string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+code+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	legacy := filepath.Join(lib, "generate")
	put(legacy, `test "$1" = --root-dir && test "$#" = 2 || exit 1
echo legacy >> "$2/log"`)
	if err := os.Symlink(legacy, entry); err != nil {
		t.Fatal(err)
	}
	run := func() error { return runNetplanStages(t.Context(), dir, entry, lib) }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "configure"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(lib, "configure")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	put(entry, `test "$#" = 5 && test -d "$5" || exit 1
echo entry >> "$2/log"`)
	if run() == nil {
		t.Fatal("missing second stage accepted")
	}
	config := filepath.Join(lib, "configure")
	put(config, `echo configure >> "$2/log"`)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	put(config, "exit 1")
	if run() == nil {
		t.Fatal("failed configure treated as legacy")
	}
	got, err := os.ReadFile(filepath.Join(dir, "log"))
	if err != nil || string(got) != "legacy\nlegacy\nentry\nconfigure\nentry\n" {
		t.Fatal(string(got), err)
	}
}

func TestInstalledNetplanGeneration(t *testing.T) {
	if os.Getenv("GFW_NETPLAN_TEST") != "isolated" {
		t.Skip("requires installed Netplan")
	}
	base := map[string]File{"/etc/netplan/85-example.yaml": {Mode: 0600, Body: "network:\n  version: 2\n  ethernets:\n    gfwtest0:\n      dhcp4: true\n"}}
	units, err := generate(t.Context(), base, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(units["10-netplan-gfwtest0.network"].Body, "DHCP=ipv4") {
		t.Fatal("missing networkd DHCP profile")
	}
}

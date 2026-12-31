package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestRun(t *testing.T) {
	const input = `drop udp any 9003 -> any any (msg:"GFW return"; content:"return-deny"; sid:1002002; rev:1;)`
	var out bytes.Buffer
	if err := run(nil, strings.NewReader(input), &out); err != nil || out.Len() != 88 || string(out.Bytes()[:4]) != "GFS1" {
		t.Fatal(err, out.Len())
	}
	out.Reset()
	if err := run(nil, strings.NewReader(input+"\ninvalid"), &out); err == nil || out.Len() != 0 {
		t.Fatal("partial output on error")
	}
	if err := run([]string{"unexpected"}, strings.NewReader(input), &out); err == nil || out.Len() != 0 {
		t.Fatal("unexpected argument")
	}
	if err := run(nil, strings.NewReader(input), shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

func TestReportOnly(t *testing.T) {
	var dst bytes.Buffer
	if err := run([]string{"--coverage"}, strings.NewReader("alert unknown sensitive-pattern\n"), &dst); err != nil || !strings.Contains(dst.String(), `"entire_input_compilable":false`) || strings.Contains(dst.String(), "sensitive-pattern") {
		t.Fatal(err, dst.String())
	}
}

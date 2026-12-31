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

func TestNativeInput(t *testing.T) {
	for _, tc := range []struct{ option, body, magic string }{
		{"--expressions", `[{"sid":1,"pattern":"a[bc]"}]`, "GFR1"},
		{"--ioc", `{"action":"log","files":[{"algorithm":"sha256","hash":"` + strings.Repeat("cd", 32) + `"}]}`, "GFI1"},
	} {
		var buf bytes.Buffer
		if e := run([]string{tc.option}, strings.NewReader(tc.body), &buf); e != nil || !strings.HasPrefix(buf.String(), tc.magic) {
			t.Fatal(tc.option, e)
		}
		for _, bad := range []string{tc.body + "{}", tc.body + " garbage", strings.Replace(tc.body, "{", `{"unknown":1,`, 1)} {
			buf.Reset()
			if err := run([]string{tc.option}, strings.NewReader(bad), &buf); err == nil || buf.Len() != 0 {
				t.Errorf("%s emitted partial image", tc.option)
			}
		}
	}
}

package shadowips

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

const sample = `drop udp any any -> any 9002 (msg:"GFW marker"; content:"audit-deny"; sid:1002001; rev:1;)`

func TestCompileLayout(t *testing.T) {
	input := " # lab\r\n\n" +
		`drop udp any any -> any 9002 (msg:"test"; content:"audit-deny"; sid:16909060; rev:1;)` + "\r\n" +
		`alert udp any 65535 -> any any (rev:4294967295; sid:4294967295; content:"a"; msg:"note: (test)";)` + "\n" +
		"\talert\tudp any any -> any any ( msg : \"Русский текст\";content:\" a:b#c \"; sid:7; rev:5; ) "
	image, err := Compile(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 8+3*80)
	copy(want, []byte{'G', 'F', 'S', '1', 0, 0, 0, 3})
	copy(want[8:], []byte{1, 2, 3, 4, 0, 0, 0x23, 0x2a, 2, 10})
	copy(want[24:], "audit-deny")
	copy(want[88:], []byte{255, 255, 255, 255, 255, 255, 0, 0, 1, 1})
	copy(want[104:], "a")
	copy(want[168:], []byte{0, 0, 0, 7, 0, 0, 0, 0, 1, 7})
	copy(want[184:], " a:b#c ")
	if !bytes.Equal(image, want) {
		t.Fatalf("GFS1 wire bytes\ngot  %x\nwant %x", image, want)
	}
}

func TestCompileBoundaries(t *testing.T) {
	var file strings.Builder
	content := strings.Repeat("ж", 32)
	for sid := 1; sid <= 64; sid++ {
		fmt.Fprintf(&file, "alert udp any 1 -> any any (content:\"%s\"; rev:3; msg:\"test\"; sid:%d;)\n", content, sid)
	}
	out, err := Compile(strings.NewReader(file.String()))
	if err != nil || len(out) != 8+64*80 || binary.BigEndian.Uint32(out[4:8]) != 64 {
		t.Fatal(len(out), err)
	}
	for i := range 64 {
		record := out[8+i*80:][:80]
		if binary.BigEndian.Uint32(record) != uint32(i+1) || record[9] != 64 || string(record[16:]) != content {
			t.Fatalf("record %d", i)
		}
	}
	file.WriteString(sample)
	if b, err := Compile(strings.NewReader(file.String())); err == nil || b != nil {
		t.Fatal("accepted 65th rule")
	}
}

func TestCompileUnsupported(t *testing.T) {
	replace := func(before, after string) string { return strings.Replace(sample, before, after, 1) }
	bad := []string{
		"", "# no active rules\n\t ", sample + "\n" + sample,
		replace("drop", "pass"), replace("udp", "tcp"), replace("->", "<>"), replace("->", "<-"),
		replace("any any", "any 4444"), replace("any any", "$HOME_NET any"), replace("any 9002", "192.0.2.1 9002"),
		replace("9002", "0"), replace("9002", "65536"), replace("9002", "+1"), replace("9002", "010"), replace("9002", "[53,80]"), replace("9002", "!53"), replace("9002", "1:2"),
		replace("sid:1002001", "sid:0"), replace("sid:1002001", "sid:4294967296"), replace("sid:1002001", "sid:-1"), replace("sid:1002001", "sid:+1"), replace("sid:1002001", "sid:"),
		replace("rev:1", "rev:0"), replace("rev:1", "rev:01"), replace("rev:1", "rev:4294967296"), replace("rev:1", "rev:x"),
		replace("audit-deny", ""), replace("audit-deny", strings.Repeat("a", 65)), replace("audit-deny", strings.Repeat("я", 33)),
		replace("audit-deny", `a\n`), replace("audit-deny", "a|42|c"), replace("audit-deny", ";"), replace("audit-deny", "x\x00y"), replace("audit-deny", "\xff"), replace("audit-deny", "un\"balanced"),
		replace(`"audit-deny"`, `!"audit-deny"`), replace(`"audit-deny"`, "unquoted"),
		replace("GFW marker", "un;supported"), replace("GFW marker", ""), replace("GFW marker", `escaped\"`),
		replace("rev:1;", "rev:1"), replace("rev:1;", "rev:1;;"), sample + " trailing", sample + sample, sample + " # comment",
		replace("content:", "content:\n"), replace("content:", "nocase; content:"),
		strings.Repeat("x", 70000),
	}
	for _, k := range []string{`msg:"GFW marker";`, `content:"audit-deny";`, "sid:1002001;", "rev:1;"} {
		bad = append(bad, replace(k, ""), replace(k, k+k))
	}
	for _, extra := range []string{"nocase;", "offset:0;", "depth:4;", "pcre:\"/x/\";", "flow:to_server;", "classtype:test;", "fast_pattern;", "gid:2;"} {
		bad = append(bad, replace("rev:1;", "rev:1; "+extra))
	}
	for i, src := range bad {
		out, err := Compile(strings.NewReader(src))
		if err == nil || out != nil {
			t.Errorf("case %d accepted %.100q", i, src)
		}
	}
}

type failedReader struct{ err error }

func (r failedReader) Read([]byte) (int, error) { return 0, r.err }

func TestCompileAllOrNothing(t *testing.T) {
	if out, err := Compile(nil); out != nil || err == nil {
		t.Fatal(out, err)
	}
	r := io.MultiReader(strings.NewReader(sample+"\n"), failedReader{io.ErrUnexpectedEOF})
	if out, err := Compile(r); out != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(out, err)
	}
	for _, bad := range []string{"invalid", strings.Replace(sample, "9002", "9003", 1)} {
		out, err := Compile(strings.NewReader(sample + "\n# skip\n" + bad))
		if out != nil || err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Fatal(out, err)
		}
	}
}

func TestStreamImage(t *testing.T) {
	stream := `alert tcp any 9101 -> any any (msg:"server"; flow:only_stream; content:"abc"; sid:42; rev:1;)`
	image, err := Compile(strings.NewReader(sample + "\n" + stream))
	if err != nil || len(image) != 168 || string(image[:4]) != "GFS2" || image[18] != 0 || image[98] != 6 {
		t.Fatalf("mixed image %x %v", image, err)
	}
	for _, bad := range []string{
		strings.Replace(stream, "only_stream", "established", 1),
		strings.Replace(stream, "only_stream", "only_stream; flow:only_stream", 1),
		strings.Replace(stream, "tcp", "udp", 1),
		strings.Replace(stream, "flow:only_stream;", "", 1),
	} {
		if b, err := Compile(strings.NewReader(sample + "\n" + bad)); err == nil || b != nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestInventory(t *testing.T) {
	const tcp = `alert tcp any 9101 -> any any (msg:"server"; flow:only_stream; content:"abc"; sid:42; rev:1;)`
	pair := sample + "\n" + tcp
	got, err := Inventory(strings.NewReader("# off\n" + pair + "\n" + tcp + "\nalert http $HOME_NET any -> any any (sid:99;)\n"))
	if err != nil || got.Active != 4 || got.TCP != 2 || got.UDP != 1 || got.ByProtocol["http"] != 1 || got.Unsupported != 1 || got.DuplicateIDs != 1 || got.Fits {
		t.Fatal(got, err)
	}
	var large strings.Builder
	for i := 1; i <= 65; i++ {
		fmt.Fprintln(&large, strings.Replace(tcp, "sid:42", fmt.Sprintf("sid:%d", i), 1))
	}
	for _, test := range []string{"", sample, pair, pair + "\n" + tcp, large.String(), "alert tcp"} {
		_, err := Compile(strings.NewReader(test))
		r, e := Inventory(strings.NewReader(test))
		if e != nil || r.Fits != (err == nil) {
			t.Fatal(e, err, r)
		}
	}
	if _, err := Inventory(strings.NewReader(pair + "\n" + strings.Repeat("x", 70000))); err == nil {
		t.Fatal("truncated inventory accepted")
	}
}

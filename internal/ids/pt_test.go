package ids

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"strings"
	"testing"
)

func ptFixture(t *testing.T, name, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	gzipWriter := gzip.NewWriter(&b)
	w := tar.NewWriter(gzipWriter)
	if err := w.WriteHeader(&tar.Header{Name: "rules/" + name + ".rules", Mode: 0600, Size: int64(len(text))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestPTAdditive(t *testing.T) {
	base := ptFixture(t, "existing", "alert udp any any -> any any (sid:1337;)\n")
	extra := ptFixture(t, "ptopen-tools", "alert tcp any any -> any any (sid:10101010;)\nalert tcp any any -> $DC_SERVERS any (sid:10101011;)\n")
	for _, source := range []string{"et-open", "et-pro"} {
		c, e := WithPT(source, base, extra)
		if e != nil || c.PTNeedsDC != 1 || c.PTCount != 1 || len(c.Counts) != 2 {
			t.Fatal(c, e)
		}
		s, e := c.Pin(map[string]string{"existing": "drop", "ptopen-tools": "alert"})
		if e != nil || s.Count != 2 || !s.HasPT() {
			t.Fatal(e)
		}
		text, e := s.render(true, "")
		if e != nil || !strings.HasPrefix(text, "drop udp") || !strings.Contains(text, "alert tcp") || !strings.Contains(text, "JSC Positive Technologies") || strings.Contains(text, "DC_SERVERS") {
			t.Fatal(e)
		}
		if _, e = s.render(true, "alert tcp any any -> any any (sid:10101010;)"); e == nil {
			t.Fatal("local SID conflict")
		}
		collision := ptFixture(t, "existing", "alert udp any any -> any any (sid:10101010;)\n")
		if _, e = WithPT(source, collision, extra); e == nil {
			t.Fatal("ET SID conflict")
		}
		if _, e = WithPT(source, base, extra[:len(extra)-4]); e == nil {
			t.Fatal("truncated PT archive")
		}
	}
}

func TestPTArchive(t *testing.T) {
	if os.Getenv("GFW_TEST_PT") == "" {
		t.Skip("requires official PT and ET archives")
	}
	et, e := os.ReadFile(os.Getenv("GFW_TEST_ET"))
	if e != nil {
		t.Fatal(e)
	}
	pt, e := os.ReadFile(os.Getenv("GFW_TEST_PT"))
	if e != nil {
		t.Fatal(e)
	}
	c, e := WithPT("et-open", et, pt)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("PT=%d DC=%d categories=%d skipped_total=%d", c.PTCount, c.PTNeedsDC, len(c.Counts), c.Skipped)
	selected := map[string]string{}
	for name := range c.Counts {
		selected[name] = "alert"
	}
	s, e := c.Pin(selected)
	if e != nil {
		t.Fatal(e)
	}
	text, e := s.render(false, "")
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("active=%d bytes=%d", s.Count, len(text))
}

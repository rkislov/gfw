package ids

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Optional syntax check. Never start a capture or use the live policy.
func TestPTSuricata(t *testing.T) {
	if os.Getenv("GFW_TEST_PT") == "" {
		t.Skip("requires PT, ET and Suricata")
	}
	base, err := os.ReadFile(os.Getenv("GFW_TEST_ET"))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := os.ReadFile(os.Getenv("GFW_TEST_PT"))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := WithPT("et-open", base, extra)
	if err != nil {
		t.Fatal(err)
	}
	a := map[string]string{}
	for name := range cat.Counts {
		a[name] = "alert"
	}
	sub, err := cat.Pin(a)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Enabled: true, Mode: "ids", Interfaces: []string{"eth0"}, HomeNet: []string{"192.0.2.0/24"}, ET: sub}
	rules, err := sub.render(false, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Mkdir(filepath.Join(dir, "output"), 0700); err != nil {
		t.Fatal(err)
	}
	conf := render(cfg, dir)
	if !strings.Contains(conf, "encryption-handling: full") {
		t.Fatal("missing TLS handling")
	}
	for name, s := range map[string]string{"suricata.yaml": conf, "local.rules": rules} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"classification.config", "reference.config"} {
		if err = os.Symlink(filepath.Join("/etc/suricata", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	log, err := exec.Command("suricata", "-T", "--init-errors-fatal", "-c", filepath.Join(dir, "suricata.yaml")).CombinedOutput()
	t.Logf("PT=%d total=%d warnings=%d errors=%d", cat.PTCount, sub.Count, strings.Count(string(log), "W: "), strings.Count(string(log), "E: "))
	for _, line := range strings.Split(string(log), "\n") {
		if strings.Contains(line, "W: ") {
			if x, _, ok := strings.Cut(line, " \""); ok {
				line = x
			}
			if len(line) > 150 {
				line = line[:150]
			}
			t.Log(line)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

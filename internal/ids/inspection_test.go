package ids

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
)

func TestProfileActions(t *testing.T) {
	const text = "# drop nothing\n  alert\ttcp any any -> any any (msg:\"drop alert\"; sid:1000001;)\ndrop ip any any -> any any (sid:1000002;)\n"
	c := Config{Enabled: true, Mode: "ips", Rules: text, FileIOC: &FileIOC{Snapshot: strings.Repeat("a", 64), Lists: map[string]string{"sha256": strings.Repeat("b", 64) + "\n"}}}
	if signatureActions(text, "policy") != text || signatureActions(text, "") != text {
		t.Fatal("changed inherited rules")
	}
	if signatureActions(text, "drop") != strings.Replace(text, "  alert", "drop", 1) {
		t.Fatal("modified non-action text")
	}
	seen := map[int]bool{}
	for _, p := range inspection.All() {
		if p.ID() == 0 || seen[p.Queue()] {
			t.Fatal(p)
		}
		seen[p.Queue()] = true
		if err := ValidateProfiles(c, []inspection.Profile{p}); err != nil {
			t.Fatal(err)
		}
		cfg := profileConfig(c, p)
		if (cfg.Rules == "") != (p.Signatures == "off") || (cfg.FileIOC == nil) != (p.Files == "off") {
			t.Fatal(p)
		}
		files := map[string]string{"local.rules": signatureActions(cfg.Rules, p.Signatures)}
		cfg.FileIOC.AddInlineRules(files, p.Files)
		if p.Files != "off" && !strings.Contains(files["local.rules"], p.Files+" http ") {
			t.Fatal(p, files)
		}
		if p.Signatures == "alert" && strings.Contains(files["local.rules"], "\ndrop ip") {
			t.Fatal(p)
		}
	}
	for _, cfg := range []Config{{Enabled: true, Mode: "ids", Rules: text, FileIOC: c.FileIOC}, {Enabled: true, Mode: "ips", Rules: text}, {Enabled: true, Mode: "ips", Rules: "# empty", FileIOC: c.FileIOC}} {
		if ValidateProfiles(cfg, []inspection.Profile{{Signatures: "alert", Files: "drop"}}) == nil {
			t.Fatal("accepted unusable profile")
		}
	}
}

package ids

import (
	"strings"
	"testing"
)

func TestEVEFilesOnlyForIOC(t *testing.T) {
	c := Config{}
	if strings.Contains(render(c, "/tmp"), "- files:") {
		t.Fatal("file events enabled without IOC")
	}
	c.FileIOC = &FileIOC{Lists: map[string]string{"sha256": strings.Repeat("a", 64) + "\n"}}
	for _, mode := range []string{"ids", "ips"} {
		c.Enabled, c.Mode = true, mode
		yaml := render(c, "/tmp")
		if !strings.Contains(yaml, "\n        - files:\n") || !strings.Contains(yaml, "\n        - alert:\n") {
			t.Error(mode)
		}
	}
}

package ids

import (
	"strings"
	"testing"
)

func TestCaptureThreads(t *testing.T) {
	c := Config{Mode: "ids", Interfaces: []string{"eth0"}}
	for _, n := range []int{0, 1, 2, 4} {
		c.CaptureThreads = n
		if !strings.Contains(render(c, "/tmp"), "threads: "+string(rune('0'+max(n, 1)))+"\n") {
			t.Fatal(n)
		}
	}
	c.CaptureThreads = 5
	if Validate(c) == nil {
		t.Fatal("unbounded threads")
	}
}

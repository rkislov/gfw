package bench

import (
	"context"
	"strings"
	"testing"
)

func TestBenchModes(t *testing.T) {
	for _, fast := range []bool{false, true} {
		script, err := rules(fast)
		if err != nil || !strings.Contains(script, "8443") || strings.Contains(script, "gfw_flow_before") != fast {
			t.Fatalf("mode %v: %v %s", fast, err, script)
		}
	}
	if Run(context.Background(), "eth0") == nil {
		t.Fatal("host interface accepted")
	}
}

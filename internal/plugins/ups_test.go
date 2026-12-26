package plugins

import (
	"context"
	"strings"
	"testing"
)

func TestUPSTarget(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.2.0.15", "192.168.10.2", "::1", "fd00::10"} {
		if !(UPS{addr, "rack-1.A_2"}).Valid() {
			t.Fatal(addr)
		}
	}
	for _, cfg := range []UPS{{"8.8.8.8", "ups"}, {"169.254.169.254", "ups"}, {"::ffff:10.1.2.3", "ups"}, {"10.2.0.15:22", "ups"}, {"10.2.0.15", "-l"}, {"::1", "a@b"}, {"::1", "abc\n"}, {"fd00::1%lo", "ups"}, {"127.0.0.1", strings.Repeat("a", 64)}} {
		if cfg.Valid() {
			t.Fatal(cfg)
		}
		if _, err := cfg.Read(context.Background()); err == nil {
			t.Fatal(cfg)
		}
	}
}
func TestUPSTelemetry(t *testing.T) {
	data, err := parseUPS("ups.status: OB LB\nbattery.charge: 15\nbattery.runtime: 380\ndriver.parameter.password: ignore\n")
	if err != nil || len(data) != 3 || data["ups.status"] != "OB LB" || data["battery.runtime"] != "380" {
		t.Fatal(data, err)
	}
	if _, err = parseUPS("battery.charge: 91"); err == nil {
		t.Fatal("missing power state")
	}
	var w limitedOutput
	if _, err = w.Write(make([]byte, 65537)); err == nil {
		t.Fatal("large output")
	}
}

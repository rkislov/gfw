package tuning

import (
	"context"
	"testing"
)

func TestBenchmark(t *testing.T) {
	a, e := Benchmark(context.Background())
	if e != nil || a.CPURate <= 0 || a.AESRate <= 0 {
		t.Fatal(a, e)
	}
	t.Log(a)
}
func TestAutomatic(t *testing.T) {
	a := Adapter{Name: "eth0", Driver: "virtio_net"}
	a.selectProfile(Request{Profile: "auto"}, Guard{})
	if a.Profile != "vm" {
		t.Fatal(a)
	}
	a.selectProfile(Request{Profile: "auto"}, Guard{IDS: []string{"eth0"}})
	if a.Profile != "ids" {
		t.Fatal(a)
	}
	a.seal()
	token := a.Token
	a.Counters = map[string]uint64{"rx_packets": 20}
	a.seal()
	if a.Token != token {
		t.Fatal("counters invalidated preview")
	}
}

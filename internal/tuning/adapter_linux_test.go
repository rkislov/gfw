package tuning

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestSteering(t *testing.T) {
	if n, e := regularRSS("RX flow hash indirection table:\n 0: 0 1 2 3\n 4: 0 1 2 3\nRSS hash key:\n"); e != nil || n != 4 {
		t.Fatal(n, e)
	}
	if _, e := regularRSS(" 0: 0 1 1 1\n"); e == nil {
		t.Fatal("custom table")
	}
	ids := cpus("0-2,32,63")
	if queueMask(ids, 0, 2) != "80000000,00000005" || queueMask(ids, 1, 2) != "1,00000002" {
		t.Fatal(ids)
	}
}
func TestTrialRollback(t *testing.T) {
	n, e := net.InterfaceByName("lo")
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	a := Adapter{Name: n.Name, Index: n.Index, MAC: n.HardwareAddr.String(), Changes: []Change{{"rx", "512", "1024", true}, {"tx", "128", "256", true}, {"gro", "1", "0", false}}}
	a.seal()
	values := map[string]string{"rx": "512", "tx": "128", "gro": "1"}
	fail := true
	makeController := func() *Controller {
		c := NewController(dir)
		c.read = func(n, k string) (string, error) { return values[k], nil }
		c.write = func(n, k, v string) error {
			if fail && k == "tx" {
				return errors.New("busy")
			}
			values[k] = v
			return nil
		}
		return c
	}
	c := makeController()
	now := time.Now()
	if e = c.apply(a, now); e == nil || values["rx"] != "512" || c.Pending() {
		t.Fatal("partial failure", e, values)
	}
	fail = false
	if e = c.apply(a, now); e != nil || !c.Pending() || values["gro"] != "1" {
		t.Fatal(e, values)
	}
	if e = c.Expire(now.Add(91*time.Second), false); e != nil || c.Pending() || values["rx"] != "512" {
		t.Fatal(e, values)
	}
	if e = c.apply(a, now); e != nil {
		t.Fatal(e)
	}
	if e = makeController().Recover(); e != nil || values["tx"] != "128" {
		t.Fatal(e, values)
	}
}
func TestIsolatedVeth(t *testing.T) {
	if os.Getenv("GFW_TEST_VETH") == "" {
		t.Skip("requires isolated veth lab0")
	}
	c := NewController(t.TempDir())
	r := Request{Name: "lab0", Profile: "custom", Custom: map[string]int{"gro": 1}}
	now := time.Now()
	a, e := c.Run("plan", r, Guard{}, now)
	if e != nil || len(a) != 1 {
		t.Fatal(a, e)
	}
	r.Token = a[0].Token
	if _, e = c.Run("apply", r, Guard{LAN: []string{"lab0"}}, now); e == nil {
		t.Fatal("LAN")
	}
	if _, e = c.Run("apply", r, Guard{}, now); e != nil {
		t.Fatal(e, a[0].Changes)
	}
	if x, e := readKnob("lab0", "gro"); e != nil || x != "1" {
		t.Fatal(x, e)
	}
	if e = c.Expire(now.Add(91*time.Second), false); e != nil {
		t.Fatal(e)
	}
	if x, e := readKnob("lab0", "gro"); e != nil || x != "0" {
		t.Fatal(x, e)
	}
	if _, e = c.Run("apply", r, Guard{}, now); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Run("confirm", r, Guard{}, now); e != nil {
		t.Fatal(e)
	}
	if e = c.Expire(now.Add(100*time.Second), false); e != nil {
		t.Fatal(e)
	}
	if x, e := readKnob("lab0", "gro"); e != nil || x != "1" {
		t.Fatal(x, e)
	}
	if _, e = c.Run("restore", r, Guard{}, now); e != nil {
		t.Fatal(e)
	}
}

func TestMSIXMapping(t *testing.T) {
	for action, want := range map[string]int{"eth0-TxRx-10": 10, "eth0-rx-0": 0, "virtio2-input.2": 2, "virtio2-output.2": 2, "eth0-TX-11": 11, "virtio2-config": -1, "virtio3-input.1": -1, "eth0-misc-x": -1, "eth0-tx-1,eth0-rx-1": -1, "eth0-rx-12": -1} {
		got, ok := vectorQueue("eth0", "virtio2", action, 12, 12)
		if ok != (want >= 0) || ok && got != want {
			t.Fatal(action, got, ok)
		}
	}
}

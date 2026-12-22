package ids

import (
	"os"
	"os/exec"
	"testing"
)

// Optional integration test in an isolated Linux namespace with eth0.
func TestETLinux(t *testing.T) {
	file := os.Getenv("GFW_TEST_ET")
	if file == "" {
		t.Skip("set GFW_TEST_ET to a local ET Open tar.gz")
	}
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	cat, e := ParseET("et-open", raw)
	if e != nil {
		t.Fatal(e)
	}
	actions := map[string]string{}
	for name := range cat.Counts {
		actions[name] = "alert"
	}
	sub, e := cat.Pin(actions)
	if e != nil {
		t.Fatal(e)
	}
	t.Log(len(actions), "categories", sub.Count, "signatures", cat.Skipped, "skipped", len(sub.Packed), "bytes")
	path, e := exec.LookPath("suricata")
	if e != nil {
		t.Fatal(e)
	}
	work, e := os.MkdirTemp("", "gfw-et-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(work)
	r, e := NewRuntime(path, work, t.TempDir(), 65534, 65534)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	c := Config{Enabled: true, Mode: "ids", Interfaces: []string{"eth0"}, HomeNet: []string{"192.168.0.0/16"}, ET: sub}
	if _, e = r.Prepare(c); e != nil {
		t.Fatal(e)
	}
	if e = r.Activate(c); e != nil {
		t.Fatal(e, r.Logs())
	}
	if e = r.Verify(c); e != nil {
		t.Fatal(e)
	}
	t.Log(r.Status())
	if os.Getenv("GFW_TEST_MIXED") != "" {
		c.Mode = "ips"
		c.FailurePolicy = "closed"
		c.Interfaces = []string{"eth0", "eth1"}
		c.Passive = []string{"eth0"}
		c.ET, e = cat.Pin(map[string]string{"emerging-scan": "drop", "emerging-dns": "alert"})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = r.Prepare(c); e != nil {
			t.Fatal(e)
		}
		if e = r.Activate(c); e != nil {
			t.Fatal(e, r.Logs())
		}
		if e = r.Verify(c); e != nil {
			t.Fatal(e)
		}
		state := r.Status()
		t.Log(state)
		if !state.Running || state.Queue == nil || len(state.Passive) != 1 || state.Passive[0] != "eth0" {
			t.Fatal(state)
		}
	}
}

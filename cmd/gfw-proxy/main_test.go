package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

func TestConfirmationAndTimeout(t *testing.T) {
	c := &controller{engine: "nginx", dir: t.TempDir(), timeout: 2 * time.Minute}
	if err := c.restore("initial"); err != nil {
		t.Fatal(err)
	}
	r := proxy.Request{Config: proxy.Config{Pools: []proxy.Pool{{Name: "site", Algorithm: "leastconn"}}}, Revision: c.state.Revision}
	if err := c.change("apply", r); err != nil {
		t.Fatal(err)
	}
	if c.change("confirm", r) == nil {
		t.Fatal("accepted stale revision")
	}
	r.Revision = c.state.Revision
	if err := c.change("confirm", r); err != nil {
		t.Fatal(err)
	}
	r = proxy.Request{Revision: c.state.Revision}
	if err := c.change("apply", r); err != nil {
		t.Fatal(err)
	}
	c.state.Deadline = time.Now().Unix() - 1
	c.observe()
	if len(c.state.Config.Pools) != 1 || c.state.Deadline != 0 {
		t.Fatal(c.state)
	}
	file := filepath.Join(c.dir, "confirmed.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var saved proxy.Config
	if json.Unmarshal(data, &saved) != nil || len(saved.Pools) != 1 || saved.Pools[0].Name != "site" {
		t.Fatal("durable state lost")
	}
}

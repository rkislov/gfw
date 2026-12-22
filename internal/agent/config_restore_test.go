package agent

import (
	"encoding/json"
	"github.com/rkislov/gfw/internal/netconfig"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupTransitionUsesPreviousManagedScope(t *testing.T) {
	m, b, dir := testManager(t)
	previous := networkReq("original").Config
	net := &fakeNetwork{current: previous}
	m.SetNetworkBackend(net)
	old := journal{Version: 16, Safety: m.safety, NetworkConfirmed: &previous, Confirmed: &Snapshot{Exists: true}}
	file := filepath.Join(dir, "restore-from.json")
	raw, _ := json.Marshal(old)
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	b.live = *old.Confirmed
	net.failActivate = true
	if e := m.Recover(); e == nil || net.restores != 1 || len(net.current.Interfaces) == 0 {
		t.Fatal("failed activation must restore managed state", e)
	}
	net.failActivate = false
	if e := m.Recover(); e != nil {
		t.Fatal(e)
	}
	if len(net.current.Interfaces) != 0 || b.live.Exists {
		t.Fatal("rollback left managed objects")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("handoff not consumed")
	}
	old.Safety.LANInterface = "other"
	raw, _ = json.Marshal(old)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	net.current = netconfig.Empty()
	if err := m.Recover(); err == nil {
		t.Fatal("accepted different LAN")
	}
}

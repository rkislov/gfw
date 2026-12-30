package agent

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
)

// One process per recovery, sharing only the private journal and live table
// with its predecessor. Run while the independent NFQUEUE owner is busy.
func TestHotRecoveryLinux(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_PHASE") != "hot-recovery" {
		t.Skip("requires isolated handoff.sh")
	}
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil || len(out) != 0 {
		t.Fatal("requires offline netns")
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	nft := NFT{Path: path}
	m, err := NewManager("/tmp/gfw-recovery-lab", nft, policy.Safety{LANInterface: "lan0", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.validateLAN = func() error { return nil }
	if m.j.Confirmed == nil {
		observed, err := nft.Snapshot()
		if err != nil || !observed.Exists || !strings.Contains(observed.Rules, "chain observe") {
			t.Fatal(err, observed)
		}
		target := Snapshot{true, observed.Rules + "\n"}
		m.j.Confirmed = &target
		m.j.ConfirmedReadback = tableReadback(target, observed)
		m.j.ConfirmedRevision = 1
		if err = m.save(m.j); err != nil {
			t.Fatal(err)
		}
	}
	if err = m.Recover(); err != nil {
		t.Fatal(err)
	}
}

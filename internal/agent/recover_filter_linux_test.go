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
		if err != nil || !observed.Exists || !strings.Contains(observed.Rules, "chain packet_audit") {
			t.Fatal(err, observed)
		}
		// Exercise adding/removing a named hit counter on the real kernel
		// while packets are outstanding, including removal after last use.
		id := policy.RuleCounterName("canary")
		added := strings.Replace(observed.Rules, "table inet gfw {", "table inet gfw {\n counter "+id+" { }", 1)
		added = strings.Replace(added, "udp dport 9997 counter", "udp dport 9997 counter name "+id, 1)
		if !strings.Contains(added, "counter name "+id) {
			t.Fatal("missing canary counter")
		}
		for _, pair := range [][2]string{{observed.Rules, added}, {added, observed.Rules}} {
			batch, ok := auditRuleUpdate(pair[0], pair[1])
			if !ok || batch == "" {
				t.Fatal("missing counter update")
			}
			if _, err := nft.run(batch, "-f", "-"); err != nil {
				t.Fatal(err)
			}
		}
		if current, err := nft.Snapshot(); err != nil || current != observed {
			t.Fatal("counter rollback", err)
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
	live, err := nft.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	before, after := "udp dport 9997", "udp dport 9996"
	if strings.Contains(live.Rules, after) {
		before, after = after, before
	}
	changed := Snapshot{true, strings.Replace(live.Rules, before, after, 1)}
	if changed == live {
		t.Fatal("missing canary rule")
	}
	for _, check := range []bool{true, false} {
		if handled, err := m.updateAuditRules(changed, check); err != nil || !handled {
			t.Fatal("in-place update", handled, err)
		}
	}
	actual, err := nft.Snapshot()
	if err != nil || actual != changed {
		t.Fatal("unexpected readback", err)
	}
	m.j.Confirmed = &changed
	m.j.ConfirmedReadback = tableReadback(changed, actual)
	if err = m.save(m.j); err != nil {
		t.Fatal(err)
	}
}

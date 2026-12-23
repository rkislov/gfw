package agent

import (
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/policy"
	"os"
	"strings"
	"testing"
	"time"
)

func TestQuarantineExpiryAndScope(t *testing.T) {
	c := policy.Default()
	c.Zones[0].Interfaces = []string{"eth1"}
	c.Zones[1].Interfaces = []string{"eth0"}
	c.Quarantine = &policy.Quarantine{Auto: true, Minutes: 2, Severity: 1, Exceptions: []string{"192.0.2.0/24"}}
	text, err := policy.CompileManaged(c, policy.Safety{LANInterface: "eth1", ManagementPort: 8443})
	if err != nil || !strings.Contains(text, "gfw:anti-lockout") || strings.Count(text, "gfw:quarantine") != 2 || strings.Index(text, "gfw:quarantine") < strings.Index(text, "chain forward") {
		t.Fatal(text, err)
	}
	q := quarantineState{}
	now := time.Now().UTC()
	candidate := ids.Alert{Src: "203.0.113.1", IFace: "eth0", Severity: 1, SID: 111, At: now.Format(time.RFC3339Nano)}
	for _, a := range []ids.Alert{{Src: "192.0.2.1", IFace: "eth0", Severity: 1}, {Src: "203.0.113.1", IFace: "eth1", Severity: 1}, {Src: "203.0.113.1", IFace: "eth0", Severity: 2}, {Src: "10.1.1.1", IFace: "eth0", Severity: 1}} {
		a.At = candidate.At
		a.SID = 111
		if q.alert(c, a, now, now) {
			t.Fatal(a)
		}
	}
	if !q.alert(c, candidate, now, now) || q.alert(c, candidate, now, now) {
		t.Fatal("duplicate")
	}
	if err := q.change(BanRequest{IP: "2001:db8::1"}, *c.Quarantine, 0, now); err != nil {
		t.Fatal(err)
	}
	rules, err := banRules(q.Active, now.Add(time.Minute))
	if err != nil || strings.Count(rules, "timeout 60s") != 2 {
		t.Fatal(rules, err)
	}
	if err := q.change(BanRequest{IP: "2001:db8::1", Remove: true}, *c.Quarantine, 0, now); err != nil {
		t.Fatal(err)
	}
	q.expire(c.Quarantine, now.Add(2*time.Minute))
	if len(q.Active) != 0 || len(q.Events) != 4 || q.Events[3].Action != "expired" {
		t.Fatal(q)
	}
}
func TestQuarantineSnapshot(t *testing.T) {
	raw := "set gfw_tmp4 {\n\t\ttype ipv4_addr\n\t\tsize 1024\t# count 1\n\t\tflags timeout\n\t\telements = { 203.0.113.1 timeout 2s }\n\t}"
	if got := restorableRules(raw); got != "set gfw_tmp4 {\n\t\ttype ipv4_addr\n\t\tsize 1024\n\t\tflags timeout\n\t}" {
		t.Fatal(got)
	}
}

type banSensor struct {
	testSensor
	rows []ids.Alert
}

func (s *banSensor) AlertsAfter(id int64) ([]ids.Alert, error) {
	var out []ids.Alert
	for _, a := range s.rows {
		if a.ID > id {
			out = append(out, a)
		}
	}
	return out, nil
}

// Only run on a disposable Linux network namespace without a gateway.
func TestQuarantineKernel(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_NFT") != "1" {
		t.Skip("requires isolated nftables namespace")
	}
	n := NFT{Path: "/usr/sbin/nft"}
	if st, err := n.Snapshot(); err != nil || st.Exists {
		t.Fatal("expected empty namespace", err)
	}
	m, _, _ := testManager(t)
	m.backend = n
	cfg := policy.Default()
	cfg.Zones[0].Interfaces = []string{m.safety.LANInterface}
	cfg.Zones[1].Interfaces = []string{"wan0"}
	cfg.Quarantine = &policy.Quarantine{Minutes: 1, Auto: true, Severity: 2}
	rules, err := policy.CompileManaged(cfg, m.safety)
	if err != nil {
		t.Fatal(err)
	}
	st := Snapshot{Exists: true, Rules: rules}
	if err = n.Replace(st); err != nil {
		t.Fatal(err)
	}
	defer n.Replace(Snapshot{})
	empty, err := n.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	m.j.FirewallConfig = &cfg
	m.j.IDSConfirmed = &ids.Config{Enabled: true}
	sensor := &banSensor{}
	m.ids = sensor
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	if e := m.maintainQuarantine(); e != nil {
		t.Fatal(e)
	}
	sensor.rows = []ids.Alert{{ID: 1, IFace: "wan0", SID: 1001, Severity: 2, Src: "203.0.113.7", At: now.Format(time.RFC3339Nano)}}
	if e := m.maintainQuarantine(); e != nil {
		t.Fatal(e)
	}
	if len(m.bans.Active) != 1 {
		t.Fatal(m.bans)
	}
	if actual, e := n.Snapshot(); e != nil || actual != empty {
		t.Fatalf("drift %v %s", e, actual.Rules)
	}
	if e := m.replaceFirewall(empty, &cfg); e != nil {
		t.Fatal(e)
	}
	set := func() string {
		out, e := n.run("", "list", "set", "inet", "gfw", "gfw_tmp4")
		if e != nil {
			t.Fatal(e)
		}
		return string(out)
	}
	if !strings.Contains(set(), "203.0.113.7") {
		t.Fatal(set())
	}
	now = now.Add(61 * time.Second)
	if e := m.maintainQuarantine(); e != nil || strings.Contains(set(), "203.0.113.7") {
		t.Fatal(e, set())
	}
}

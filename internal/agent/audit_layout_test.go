package agent

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestStrictAuditQueueWidth(t *testing.T) {
	for n := 1; n <= 8; n++ {
		c := policy.Default()
		c.PacketAudit = true
		raw, err := policy.CompileLoggedQueues(c, policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1, n)
		if err != nil || liveAuditWidth(raw) != n {
			t.Fatal(n, err, liveAuditWidth(raw))
		}
		if _, ok := splitAuditTable(raw); !ok {
			t.Fatalf("cannot update unchanged hook %d", n)
		}
	}
	for _, raw := range []string{"counter queue to symhash mod 2 offset 43151", "counter queue to 43150 bypass", "counter queue to symhash mod 9 offset 43150", "queue to 43150"} {
		if queueWidth(raw) != 0 {
			t.Fatal(raw)
		}
	}
}

func TestJournalPlanUsesBoundQueues(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ga-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	state := auditState{TargetQueues: 2, Audit: traffic.AuditStats{Ready: true, Queues: 4}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { jsonResponse(w, 200, state) })}
	go srv.Serve(ln)
	defer srv.Close()
	m, err := NewManager(dir, &fakeNFT{}, policy.Safety{LANInterface: "lan0", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.SetAuditSocket(path)
	m.validateLAN = func() error { return nil }
	c := policy.Default()
	c.PacketAudit = true
	p, err := m.plan(c, 7)
	if err != nil || !strings.Contains(p.NFTables, "counter queue to symhash mod 2 offset 43150") {
		t.Fatal("target queues", err, p.NFTables)
	}
	for _, n := range []int{2, 4, 8} {
		snap := Snapshot{Exists: true, Rules: fmt.Sprintf("chain packet_audit {\n counter queue to symhash mod %d offset 43150\n}", n)}
		if got := m.checkAuditWidth(snap); (got == nil) != (n <= 4) {
			t.Fatal(n, got)
		}
	}
}

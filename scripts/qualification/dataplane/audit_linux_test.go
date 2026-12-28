package bench

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/l7"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

// TestInlineAudit only runs in the offline topology created by audit.sh.
func TestInlineAudit(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" {
		t.Skip("requires audit.sh")
	}
	if _, err := os.Stat("/run/netns/lan"); err != nil {
		t.Fatal("missing isolated audit environment")
	}
	prof := inspection.Profile{Signatures: "policy", Files: "off"}
	c := policy.Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Zones[1].Interfaces = []string{"wan0"}
	allow := policy.Rule{ID: "echo", Name: "Echo", Enabled: true, Chain: "forward", Family: "ipv4", Protocol: "udp", Action: "accept", SourceZone: "lan", DestinationZone: "wan", Inspection: &prof, LogRequired: true}
	deny := allow
	deny.ID, deny.Name, deny.Action, deny.DestinationPort, deny.Inspection = "deny", "Deny", "drop", 9001, nil
	stream := allow
	stream.ID, stream.Name, stream.Protocol, stream.DestinationPort = "stream", "Stream", "tcp", 8443
	files := inspection.Profile{Signatures: "policy", Files: "drop"}
	web := stream
	web.ID, web.Name, web.DestinationPort, web.Inspection = "web", "HTTP", 8080, &files
	web.L7 = &l7.Policy{Unknown: "log", Groups: []l7.Group{
		{Name: "Forbidden", Apps: []string{"TestSite"}, HostSuffixes: []string{"blocked.example"}, Action: "drop"},
		{Name: "Web", Apps: []string{"HTTP"}, Action: "log"},
	}}
	c.Rules = []policy.Rule{deny, allow, stream, web}
	ioc := ids.FileIOC{Snapshot: strings.Repeat("a", 64), Lists: map[string]string{"sha256": fmt.Sprintf("%x\n", sha256.Sum256([]byte("GFW-file-marker")))}}
	if err := ioc.Validate(); err != nil {
		t.Fatal(err)
	}
	rules := map[string]string{}
	ioc.AddInlineRules(rules, files.Files)
	for name, data := range rules {
		if err := os.WriteFile("/tmp/"+name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c.NAT = []policy.NAT{{ID: "out", Name: "Outbound", Type: "masquerade", SourceZone: "lan", DestinationZone: "wan", Protocol: "any", Enabled: true}}
	plan, err := dataplane.CompileInline(os.Getenv("GFW_PATH"), c, policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1)
	if err != nil {
		t.Fatal(err)
	}
	fw := plan.NFT
	for name, body := range map[string]string{"audit.conf": plan.Startup, "activate.cli": strings.Join(plan.Activate, "\n") + "\n", "vpp.cli": strings.Join(plan.Commands, "\n") + "\n"} {
		if err := os.WriteFile("/tmp/"+name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fw += fmt.Sprintf(`
table inet lab_ips {
 chain reference {
  type filter hook forward priority -10; policy accept;
  iifname "lan0" oifname "wan0" udp dport 9001 counter comment "denied"
  iifname "lan0" oifname "wan0" udp dport {9000,9002} counter comment "echo"
  iifname "lan0" oifname "wan0" tcp dport 8443 counter comment "stream"
  iifname "lan0" oifname "wan0" tcp dport 8080 counter comment "web"
  iifname "wan0" oifname "lan0" tcp sport 8080 counter comment "web_replies"
  iifname "wan0" oifname "lan0" counter comment "replies"
 }
 chain inspect {
  type filter hook forward priority 10; policy drop;
  %s counter queue to %d comment "inspected"
  %s counter queue to %d comment "files"
 }
 chain passed {
  type filter hook forward priority 20; policy accept;
  counter comment "delivered"
 }
}
`, policy.InspectionMatch(prof), prof.Queue(), policy.InspectionMatch(files), files.Queue())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	col, err := traffic.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer col.Close()
	stop, err := l7.StartAudit(col)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	dpi, err := l7.Open(col)
	if err != nil {
		t.Fatal(err)
	}
	defer dpi.Close()
	dpi.Sync(c.L7Bindings(policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1))
	db := traffic.Connect(traffic.Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	if err = db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	ready := false
	for ctx.Err() == nil {
		st, e := col.Status(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if st.Audit.Errors+st.Audit.KernelDrops+st.Audit.Rejected+st.Lost+st.Evicted+st.NFLOGInvalid+st.BufferOverflow != 0 {
			t.Fatalf("collector loss %+v", st)
		}
		if !ready && st.NFLOG {
			if e = os.WriteFile("/tmp/lab.nft", []byte(fw), 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile("/tmp/ready", []byte(fmt.Sprint(prof.Queue(), " ", files.Queue(), "\n")), 0600); e != nil {
				t.Fatal(e)
			}
			ready = true
		}
		batch, e := col.PeekBulk(ctx, traffic.BulkSize)
		if e != nil {
			t.Fatal(e)
		}
		if batch.Count > 0 {
			if e = db.InsertParallel(ctx, batch); e != nil {
				t.Fatal(e)
			}
			if e = col.Ack(ctx, batch.Cursor); e != nil {
				t.Fatal(e)
			}
			continue
		}
		if _, e = os.Stat("/tmp/done"); e == nil && st.Buffered == 0 && st.Queued == 0 {
			t.Logf("audit %+v L7 %+v", st.Audit, dpi.Status())
			if dpi.Status().Errors > 0 || dpi.Status().Denied == 0 || dpi.Status().Classified < 3 {
				t.Fatal("L7 not enforced")
			}
			t.Logf("NFLOG %d, lost %d, invalid %d, overflow %d", st.NFLOGReceived, st.Lost, st.NFLOGInvalid, st.BufferOverflow)
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal(ctx.Err())
}

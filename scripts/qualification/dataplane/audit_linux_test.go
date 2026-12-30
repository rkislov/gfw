package bench

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/tuning"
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
	c.AuditTickets = true
	c.AuditLocal = true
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
	web.Gateway, web.DestinationZone = "group:lab", ""
	web.L7 = &l7.Policy{Unknown: "log", Groups: []l7.Group{
		{Name: "Forbidden", Apps: []string{"TestSite"}, HostSuffixes: []string{"blocked.example"}, Action: "drop"},
		{Name: "Web", Apps: []string{"HTTP"}, Action: "log", SDWAN: true},
	}}
	native := os.Getenv("GFW_ACL_SIZE") != ""
	profile := os.Getenv("GFW_AUDIT_PROFILE")
	port := 9000
	deadline := 60 * time.Second
	if profile == "udp" || profile == "dns" {
		deadline = 20 * time.Minute
		if profile == "dns" {
			port = 53
		}
		cat, err := l7.Catalog()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("nDPI %s catalog %d", cat.Version, len(cat.Apps))
		if len(cat.Apps) < 200 {
			t.Fatal("incomplete nDPI catalog")
		}
		allow.L7 = &l7.Policy{Unknown: "log"}
		// Use every selectable detector. Leave HTTP blocking on the
		// independent web rule and respect the per-group size bound.
		for i, app := range cat.Apps {
			if i%256 == 0 {
				allow.L7.Groups = append(allow.L7.Groups, l7.Group{Name: fmt.Sprintf("Catalog%d", i/256+1), Action: "log"})
			}
			g := &allow.L7.Groups[i/256]
			g.Apps = append(g.Apps, app.Name)
		}
		if err := allow.L7.Validate(); err != nil {
			t.Fatal(err)
		}
		t.Logf("nDPI policy includes %d applications in %d groups", len(cat.Apps), len(allow.L7.Groups))
		stream.L7 = allow.L7
		// Independent, non-overlapping Linux denies also run with VPP ACLs.
		limit := 2000
		if size := os.Getenv("GFW_ACL_SIZE"); size == "5000" || size == "20000" {
			limit = 5000
		} else if size == "50000" || size == "100000" || size == "10000" {
			// Reserve the four service rules below within the policy limit.
			limit = 10000 - 4
		}
		for i := range limit {
			r := deny
			r.ID = fmt.Sprintf("scale%04d", i)
			r.Name = r.ID
			r.DestinationPort = 60000 + i%5000
			r.Source = "192.0.2.0/24"
			r.Destination = "198.51.100.2/32"
			if i >= 5000 {
				r.Destination = "198.51.100.3/32"
			}
			c.Rules = append(c.Rules, r)
		}
	}
	c.Rules = append(c.Rules, deny, allow, stream, web)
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
	if plan.Startup != "" && os.Getenv("GFW_MULTI_WORKER") == "1" {
		plan, err = plan.WithWorkers(tuning.CPUAllocation{Panel: []int{0}, Workers: []int{1, 2, 3}, Active: true}, 2)
		if err != nil {
			t.Fatal(err)
		}
	}
	var annotate func(*traffic.Event)
	if native {
		annotate = prepareACL(t, &plan)
	}
	fw := plan.NFT
	if plan.Startup != "" && os.Getenv("GFW_PRIVATE_TICKETS") == "1" {
		privateTickets(t, "wan0")
		privateTickets(t, "lan0")
		// The private point-to-point links have no QoS or policy routing.
		// Preserve only the unmarked ticket range for TC, restore all other marks.
		const restore = "meta mark 2684354560-2818572287 meta mark set 0x00000000 return"
		if strings.Count(fw, restore) != 1 {
			t.Fatal("missing ticket restore")
		}
		fw = strings.Replace(fw, restore, "meta mark 2684354560-2818572287 return", 1)
	}
	for name, body := range map[string]string{"audit.conf": plan.Startup, "activate.cli": strings.Join(plan.Activate, "\n") + "\n", "vpp.cli": strings.Join(plan.Commands, "\n") + "\n"} {
		if err := os.WriteFile("/tmp/"+name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fw += fmt.Sprintf(`
table inet lab_ips {
 chain reference {
  type filter hook forward priority -10; policy accept;
  iifname "lan0" oifname "wan0" udp dport 60000-64999 counter comment "primary"
  iifname "lan0" oifname "wan0" udp dport 10000-59999 counter comment "scale"
  iifname "lan0" oifname "wan0" udp dport 9001 counter comment "denied"
  iifname "lan0" oifname "wan0" udp dport {%d,9002} counter comment "echo"
  iifname "lan0" oifname "wan0" tcp dport 8443 counter comment "stream"
  iifname "lan0" oifname "wan0" tcp dport 8080 counter comment "web"
  iifname "lan0" tcp dport 8080 tcp flags & (syn | ack) == syn meta mark 0x%08x counter comment "sdwan_syn"
  iifname "lan0" tcp dport 8080 tcp flags & (syn | ack) == syn meta mark 0 counter comment "default_syn"
  iifname "wan0" oifname "lan0" tcp sport 8080 counter comment "web_replies"
  iifname "wan0" oifname "lan0" counter comment "replies"
 }
 chain inspect {
  type filter hook forward priority 10; policy drop;
  %s counter queue to %d comment "inspected"
  %s counter queue to %d comment "files"
 }
 chain translated {
  type filter hook postrouting priority 105; policy accept;
  oifname "wan0" ip saddr 198.51.100.1 udp dport 10000-59999 counter comment "scale_snat"
  oifname "wan0" ip saddr 198.51.100.1 udp dport 60000-64999 counter comment "primary_leaks"
 }
 chain passed {
  type filter hook forward priority 20; policy accept;
  counter comment "delivered"
  oifname "wan0" counter comment "tx_wan"
  oifname "lan0" counter comment "tx_lan"
 }
}
`, port, policy.GatewayMark(web.Gateway), policy.InspectionMatch(prof), prof.Queue(), policy.InspectionMatch(files), files.Queue())
	if duration := os.Getenv("GFW_STREAM_SECONDS"); duration != "" && duration != "0" {
		seconds, e := strconv.Atoi(duration)
		if e != nil || seconds < 1 || seconds > 86400 {
			t.Fatal("invalid stream duration")
		}
		deadline += time.Duration(seconds)*time.Second + 30*time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline+time.Hour)
	defer cancel()
	col, err := traffic.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer col.Close()
	stop, err := l7.StartAnnotatedAudit(col, annotate)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if plan.Startup != "" {
		closeVPP, err := col.ServeVPP("/run/gfw-agent/vpp-audit")
		if err != nil {
			t.Fatal(err)
		}
		defer closeVPP()
	}
	dpi, err := l7.Open(col)
	if err != nil {
		t.Fatal(err)
	}
	defer dpi.Close()
	dpi.Sync(c.L7Bindings(policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1))
	db := traffic.Connect(traffic.Destination{NativePort: os.Getenv("GFW_TEST_NATIVE_PORT"), URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	defer db.Close()
	if err = db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	outage, err := strconv.Atoi("0" + os.Getenv("GFW_LIVE_OUTAGE"))
	if err != nil || outage > 3600 {
		t.Fatal("invalid ClickHouse outage")
	}
	// Removing a base chain unregisters a hook and can invalidate
	// outstanding FORWARD verdicts (ENOENT). Install once at setup and
	// modify only the set, leaving every hook registered during traffic.
	if outage > 0 {
		fw += `
table inet gfw_ch_test {
 set unavailable { type inet_service; }
 chain block_db {
  type filter hook output priority -10; policy accept;
  oifname "lo" ip daddr 127.0.0.1 tcp dport @unavailable reject with tcp reset
 }
}
`
	}
	var outageStart time.Time
	var cursor int64
	var failed bool
	ready := false
	for ctx.Err() == nil {
		st, e := col.Status(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if status := dpi.Status(); status.Errors > 0 || !status.Running {
			t.Fatalf("L7 fault %+v, audit %+v", status, st.Audit)
		}
		if st.Audit.VPPErrors+st.Audit.Errors+st.Audit.KernelDrops+st.Audit.Rejected+st.Lost+st.Evicted+st.NFLOGLoss+st.ConntrackLoss+st.NFLOGInvalid+st.BufferOverflow != 0 {
			t.Fatalf("collector loss %+v", st)
		}
		if !ready && st.NFLOG {
			if e = os.WriteFile("/tmp/sdwan.mark", []byte(fmt.Sprintf("0x%08x", policy.GatewayMark(web.Gateway))), 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile("/tmp/lab.nft", []byte(fw), 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile("/tmp/ready", []byte(fmt.Sprint(prof.Queue(), " ", files.Queue(), "\n")), 0600); e != nil {
				t.Fatal(e)
			}
			ready = true
		}
		batch, e := col.ExportBulk(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if batch.Count > 0 {
			// Exercise the same destination and protected cursor while forwarding.
			// The test namespace is shared only with its private ClickHouse container.
			if outage > 0 && batch.Protected && st.Audit.Committed > 0 {
				if outageStart.IsZero() {
					cmd := exec.CommandContext(ctx, "nft", "-f", "-")
					cmd.Stdin = strings.NewReader("add element inet gfw_ch_test unavailable { 8123, 9000 }\n")
					if out, e := cmd.CombinedOutput(); e != nil {
						t.Fatalf("isolate storage %s %v", out, e)
					}
					outageStart = time.Now()
					cursor = batch.Cursor
				}
				if cursor != batch.Cursor {
					t.Fatal("advanced cursor while offline")
				}
				if time.Since(outageStart) < time.Duration(outage)*time.Second {
					if db.InsertParallel(ctx, batch) == nil {
						t.Fatal("storage unexpectedly available")
					}
					failed = true
					time.Sleep(200 * time.Millisecond)
					continue
				}
				if e := exec.CommandContext(ctx, "nft", "flush", "set", "inet", "gfw_ch_test", "unavailable").Run(); e != nil {
					t.Fatal(e)
				}
				if !failed {
					t.Fatal("no failed insert")
				}
				t.Logf("ClickHouse isolated for %ds during forwarding, queued=%d cursor=%d", outage, st.Queued, cursor)
				outage = 0
			}
			// A temporary receipt timeout must not tear down the reader.
			// Retry the same frozen bytes. Never ACK a failed attempt.
			for retries := 0; ; retries++ {
				e = db.InsertParallel(ctx, batch)
				if e == nil {
					break
				}
				if !batch.Protected || retries >= 4 || ctx.Err() != nil {
					t.Fatal(e)
				}
				t.Logf("retry frozen cursor %d after %v", batch.Cursor, e)
				time.Sleep(time.Duration(1<<retries) * 250 * time.Millisecond)
			}
			if e = col.Ack(ctx, batch.Cursor); e != nil {
				t.Fatal(e)
			}
			continue
		}
		if _, e = os.Stat("/tmp/done"); e == nil && st.Buffered == 0 && st.Queued == 0 {
			if outage != 0 {
				t.Fatal("outage not exercised")
			}
			check, err := db.CheckAudit(ctx, st.Run, st.AuditWindow)
			if err != nil || !check.Matched {
				t.Fatalf("audit reconciliation %+v %v", check, err)
			}
			path, err := db.CheckPath(ctx, st.Run, st.AuditWindow)
			if err != nil || path.Packets != check.Rows {
				t.Fatalf("path %+v %v", path, err)
			}
			t.Logf("paths %+v", path)
			if plan.Startup != "" && os.Getenv("GFW_PRIVATE_TICKETS") == "1" && (path.VPPConflicts != 0 || path.VPPOriginal == 0 || path.VPPReply == 0) {
				t.Fatal("private VPP ticket mismatch", path)
			}
			t.Logf("NFQUEUE IDs %d offsets %d breaks %d, pairs %d + %d", check.QueueIDs, check.QueueOffsets, st.Audit.QueueBreaks, path.OriginalPairs, path.ReplyPairs)
			if check.QueueIDs != check.Rows || check.QueueOffsets != 1 || st.Audit.QueueBreaks != 0 || path.InvalidRules != 0 || path.OriginalPairs != check.Original || path.ReplyPairs != check.Reply {
				t.Fatal("inconsistent kernel IDs or direction", check, path)
			}
			if path.TicketPairs != path.Packets || path.Ambiguous != 0 {
				t.Fatal("missing or ambiguous packet ticket", path)
			}
			if path.MissingRule+path.WrongDirection+path.TupleMismatch+path.NoTrace+path.FlowConflicts+path.RuleDeficit+path.RuleSurplus != 0 {
				t.Fatal("unpaired firewall observation", path)
			}
			if plan.Startup != "" && os.Getenv("GFW_MULTI_WORKER") == "1" {
				if st.Audit.RingFrames == 0 || st.Audit.RingRows != st.Audit.VPPEgress+st.Audit.VPPDenied {
					t.Fatal("incomplete VPP ring", st.Audit)
				}
				if st.Audit.WorkerDetails[1].LAN == 0 || st.Audit.WorkerDetails[2].WAN == 0 {
					t.Fatal("inactive exit worker", st.Audit.WorkerDetails)
				}
			}
			var total uint64
			var before int64
			for {
				segments, err := col.AuditSegments(ctx, before)
				if err != nil {
					t.Fatal(err)
				}
				if len(segments) == 0 {
					break
				}
				for _, seg := range segments {
					v, err := db.CheckAudit(ctx, seg.Run, seg.Window)
					if err != nil || !v.Matched || !v.DirectionsMatch || v.QueueIDs != v.Rows || v.QueueOffsets != 1 {
						t.Fatalf("segment reconciliation %+v %v", v, err)
					}
					// A long run outlives the two hot ledger blocks. Reconcile
					// every sealed segment rather than extrapolating its tail.
					if st.Audit.Committed > check.Rows {
						segmentPath, err := db.CheckPath(ctx, seg.Run, seg.Window)
						if err != nil || segmentPath.OriginalPairs != v.Original || segmentPath.ReplyPairs != v.Reply || segmentPath.InvalidRules != 0 || segmentPath.TicketPairs != v.Rows || segmentPath.RuleSurplus != 0 || segmentPath.RuleDeficit != 0 {
							t.Fatalf("segment path %+v, %v", segmentPath, err)
						}
					}
					total += v.Unique
					before = seg.ID
				}
			}
			if st.Audit.QueueSeen != st.Audit.Committed {
				t.Fatalf("NFQUEUE %d, committed %d", st.Audit.QueueSeen, st.Audit.Committed)
			}
			if total != st.Audit.Committed {
				t.Fatalf("verified %d of %d", total, st.Audit.Committed)
			}
			t.Logf("reconciled %d unique packet IDs", total)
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

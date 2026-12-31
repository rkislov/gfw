//go:build gfwload

package traffic

import (
	"encoding/json"
	"net/url"
	"os"
	"testing"
)

// Replay an isolated Native export, including all lanes and surrounding
// NFLOG and VPP observations. The live client and NFQUEUE evidence must
// be checked separately. Do not infer the sender count from ClickHouse.
func TestReplayLanePaths(t *testing.T) {
	if os.Getenv("GFW_LANE_REPLAY") != "isolated" {
		t.Skip("requires isolated archive")
	}
	db := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	defer db.Close()
	ctx := t.Context()
	raw, err := db.request(ctx, `SELECT substring(event_id,1,32) AS run,min(at_ms) AS lo,max(at_ms) AS hi,count() AS n
 FROM gfw_traffic_v1 WHERE kind='packet' GROUP BY run ORDER BY run FORMAT JSON`, nil, url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Data []struct {
			Run    string
			Lo, Hi int64
			N      uint64
		}
	}
	if err = json.Unmarshal(raw, &result); err != nil || len(result.Data) < 2 {
		t.Fatal(err, string(raw))
	}
	for _, lane := range result.Data {
		for first := uint64(1); first <= lane.N; first += auditSpan {
			w := AuditWindow{MinMS: lane.Lo, MaxMS: lane.Hi, First: first, Last: min(lane.N, first+auditSpan-1)}
			a, e := db.CheckAudit(ctx, lane.Run, w)
			if e != nil || a.Missing+a.Duplicates != 0 || a.Rows != a.Unique || a.Rows != a.QueueIDs || a.QueueOffsets != 1 || a.Rows != w.Last-w.First+1 || a.Original+a.Reply != a.Rows {
				t.Fatal("packet IDs", a, e)
			}
			p, e := db.CheckLanePath(ctx, lane.Run, w)
			if e != nil || p.Packets != a.Rows || p.TicketPairs != p.Packets || p.OriginalPairs != a.Original || p.ReplyPairs != a.Reply || p.Ambiguous+p.MissingRule+p.InvalidRules+p.WrongDirection+p.TupleMismatch+p.NoTrace+p.FlowConflicts+p.RuleDeficit+p.RuleSurplus+p.VPPConflicts != 0 {
				t.Fatal("path", p, e)
			}
			t.Logf("lane %s serials %d..%d verified %d original %d reply %d", lane.Run[30:], w.First, w.Last, a.Rows, a.Original, a.Reply)
		}
	}
}

// An archived WAL segment can end before auditSpan because a commit group
// crosses the boundary. Do not substitute the time range of the entire run.
func TestReplayLaneSegment(t *testing.T) {
	if os.Getenv("GFW_LANE_REPLAY") != "isolated" || os.Getenv("GFW_REPLAY_SEGMENT") == "" {
		t.Skip("requires isolated archive and exact segment metadata")
	}
	var seg AuditSegment
	if err := json.Unmarshal([]byte(os.Getenv("GFW_REPLAY_SEGMENT")), &seg); err != nil || !validWindow(seg.Run, seg.Window) {
		t.Fatal("invalid replay segment", err)
	}
	w := seg.Window
	db := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	defer db.Close()
	ctx := t.Context()
	a, err := db.CheckAudit(ctx, seg.Run, w)
	if err != nil || !a.Matched || a.QueueOffsets != 1 || a.QueueIDs != a.Rows || a.Unique != w.Last-w.First+1 {
		t.Fatalf("segment IDs %+v %v", a, err)
	}
	p, err := db.CheckLanePath(ctx, seg.Run, w)
	if err != nil || p.Packets != a.Rows || p.TicketPairs != a.Rows || p.OriginalPairs != a.Original || p.ReplyPairs != a.Reply || p.Ambiguous+p.MissingRule+p.InvalidRules+p.WrongDirection+p.TupleMismatch+p.NoTrace+p.FlowConflicts+p.RuleDeficit+p.RuleSurplus+p.VPPConflicts != 0 {
		t.Fatalf("segment path %+v %v", p, err)
	}
	t.Logf("lane %s serials %d..%d verified %d original %d reply %d path %+v", seg.Run[30:], w.First, w.Last, a.Rows, a.Original, a.Reply, p)
}

package bench

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

// Cross-check every LAN frame including retransmissions. Bind each shadow
// decision to the exact WAL sequence whose header completed the visible name.
func verifyHostProfiles(t *testing.T, ctx context.Context, d traffic.Destination, run string) {
	t.Helper()
	var linux struct {
		Frames []string
		Last   map[int]string
	}
	raw, err := os.ReadFile("/run/gfw-fast/linux-hosts.json")
	if err != nil || json.Unmarshal(raw, &linux) != nil || len(linux.Last) != 16 || len(linux.Frames) > 2048 {
		t.Fatal("missing or malformed Linux profile evidence")
	}
	matches := []string{"1|3|GFWMAX|max", "2|1|GFWRutube|rutube", "3|2|GFWYandex|yandex", "4|3|GFWMailRu|mailru", "5|1|GFWVK|vk"}
	frames := map[string]int{}
	decisions := map[int]string{}
	for _, line := range linux.Frames {
		parts := strings.SplitN(line, "|", 4)
		if len(parts) != 4 {
			t.Fatal("invalid Linux receipt")
		}
		frames[strings.Join(parts[:3], "|")]++
		if parts[3] == "-" {
			continue
		}
		port, err := strconv.Atoi(parts[0])
		if err != nil || port < 8100 || port > 8114 || port%10 >= 5 || decisions[port] != "" || parts[3] != matches[port%10] || linux.Last[port] != parts[2] {
			t.Fatalf("wrong Linux profile decision %s", line)
		}
		decisions[port] = parts[3]
	}
	if len(decisions) != 10 {
		t.Fatal("missing Linux matches")
	}
	raw, err = os.ReadFile("/run/gfw-fast/host-shadow")
	if err != nil {
		t.Fatal(err)
	}
	shadow := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		id, decision, ok := strings.Cut(line, "|")
		if !ok || shadow[id] != "" {
			t.Fatal("missing or duplicate VPP host receipt")
		}
		shadow[id] = decision
	}
	if len(shadow) != 16 {
		t.Fatalf("host receipts got %d want 16", len(shadow))
	}
	rows := directQuery(t, ctx, d, fmt.Sprintf(`WITH splitByChar('|',flow_id) AS f, '%s-v-' AS prefix
 SELECT substring(event_id,length(prefix)+1), sport, dport, f[7]
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,prefix)
 AND proto=6 AND (sport=8444 OR dport=8444) FORMAT TabSeparated`, run))
	defer rows.Close()
	lines := bufio.NewScanner(rows)
	checked := 0
	for lines.Scan() {
		part := strings.Split(lines.Text(), "\t")
		if len(part) != 4 {
			t.Fatal("invalid profile receipt")
		}
		key := strings.Join(part[1:], "|")
		if frames[key] <= 0 {
			t.Fatalf("unexpected profile packet %s", key)
		}
		if frames[key]--; frames[key] == 0 {
			delete(frames, key)
		}
		proposed, ok := shadow[part[0]]
		if !ok {
			continue
		}
		port, err := strconv.Atoi(part[1])
		if err != nil || part[2] != "8444" || linux.Last[port] != part[3] || port < 8100 || port > 8117 || port%10 > 7 {
			t.Fatalf("wrong host packet %s", key)
		}
		http, outcome := 0, 2
		if port < 8110 {
			http = 1
		}
		if port == 8107 {
			outcome = 3
		} // no Host
		if port == 8117 {
			outcome = 4
		} // ECH
		result := decisions[port]
		if result == "" {
			result = "0|0|-|-"
		}
		want := fmt.Sprintf("215|profiles|%d|%d|%d|%s", port, http, outcome, result)
		if proposed != want {
			t.Fatalf("host shadow mismatch %s want %s", proposed, want)
		}
		delete(shadow, part[0])
		delete(linux.Last, port)
		checked++
	}
	if lines.Err() != nil || len(frames) != 0 || len(linux.Last) != 0 || checked != 16 {
		t.Fatalf("host readback error=%v missing=%d unverified=%d", lines.Err(), len(frames), len(linux.Last))
	}
	t.Logf("host shadow receipts revision=215 frames=%d flows=16 http=5 tls=5 negative=6 differences=0", len(linux.Frames))
}

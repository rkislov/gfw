package bench

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

// ET Open signatures in the pinned qualification snapshot, independent
// of the shadow group. They must survive on the same packet in ClickHouse.
func profileTLSAlert(port int) string {
	switch port {
	case 8140:
		return "SID 2071628"
	case 8144:
		return "SID 2035463,2060505"
	}
	return ""
}

// Expected outcomes are independent of the policy compiler and the Linux
// replay. The two priority orders deliberately disagree on the same hosts.
func expectedHostDecisions(order string) map[int]string {
	expect := map[int]string{}
	for i, entry := range []string{"1|3|GFWMAX|max", "2|1|GFWRutube|rutube", "3|2|GFWYandex|yandex", "4|3|GFWMailRu|mailru", "5|1|GFWVK|vk"} {
		if order != "" {
			entry += "|1|-|-"
		}
		expect[8100+i] = entry
		expect[8110+i] = entry
	}
	if order == "" {
		return expect
	}
	for _, s := range []struct {
		index                  int
		app, category          string
		service, categoryFirst string
	}{
		{0, "Telegram", "Chat", "8|3|telegram|2", "9|1|chat|2"},
		{1, "Google", "Web", "9|2|google|2", "11|2|google|2"},
		{2, "YouTube", "Media", "10|3|youtube|2", "8|1|media|2"},
		{3, "WhatsApp", "Chat", "11|2|whatsapp|2", "9|1|chat|2"},
		{4, "Discord", "Collaborative", "12|1|discord|2", "14|1|discord|2"},
		{5, "Github", "Collaborative", "13|3|github|2", "15|3|github|2"},
		{6, "Signal", "Chat", "15|1|chat|3", "9|1|chat|3"},
		{7, "YouTubeUpload", "Media", "10|3|youtube|2", "8|1|media|3"},
		{8, "GoogleDocs", "Collaborative", "9|2|google|2", "11|2|google|2"},
		{11, "YouTube", "Media", "10|3|youtube|2", "8|1|media|2"},
	} {
		value := s.service
		if order == "categories" {
			value = s.categoryFirst
		}
		part := strings.Split(value, "|")
		for _, test := range []struct {
			base   int
			master string
		}{{8120, "HTTP"}, {8140, "TLS"}} {
			if s.index == 11 && test.master == "HTTP" {
				continue
			}
			expect[test.base+s.index] = strings.Join([]string{part[0], part[1], s.app, part[2], part[3], test.master, s.category}, "|")
		}
	}
	expect[8129] = "7|2|Internal|private|1|-|-"
	expect[8149] = expect[8129]
	return expect
}

// Cross-check every LAN frame including retransmissions. Bind each shadow
// decision to the exact WAL sequence whose header completed the visible name.
func verifyHostProfiles(t *testing.T, ctx context.Context, d traffic.Destination, run string) {
	t.Helper()
	order := os.Getenv("GFW_LAB_L7_APPS")
	flowCount, revision := 16, 215
	if order != "" {
		flowCount, revision = 40, 216
	}
	cacheMode := os.Getenv("GFW_LAB_L7_CACHE") == "1"
	defaults := os.Getenv("GFW_LAB_L7_DEFAULTS") == "1"
	wantDecisions := expectedHostDecisions(order)
	if cacheMode {
		revision = 217
		// 8147 is YouTubeUpload. 8151 repeats the earlier SNI in a new
		// connection after activation. Both use the changed group action.
		for _, port := range []int{8147, 8151} {
			parts := strings.Split(wantDecisions[port], "|")
			if order == "categories" {
				parts[1] = "3"
			} else {
				parts[1] = "1"
			}
			wantDecisions[port] = strings.Join(parts, "|")
		}
	}
	if defaults {
		flowCount = 48
		// In the reference nDPI recognizes the outer application, never
		// a domain group, on the second ECH control.
		wantDecisions[8155] = wantDecisions[8151]
	}
	rows := directQuery(t, ctx, d, fmt.Sprintf(`WITH splitByChar('|',flow_id) AS f, '%s-v-' AS prefix
 SELECT substring(event_id,length(prefix)+1), sport, dport, f[7], f[5]
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,prefix)
 AND proto=6 AND (sport=8444 OR dport=8444)
 ORDER BY toUInt64(substring(event_id,length(prefix)+1)) FORMAT TabSeparated`, run))
	defer rows.Close()
	lines := bufio.NewScanner(rows)
	var packets [][]string
	var sequence strings.Builder
	var prev uint64
	for lines.Scan() {
		part := strings.Split(lines.Text(), "\t")
		if len(part) != 5 {
			t.Fatal("invalid profile receipt")
		}
		id, err := strconv.ParseUint(part[0], 10, 64)
		if err != nil || id <= prev || len(packets) >= 2048 {
			t.Fatal("invalid VPP sequence for L7 replay")
		}
		prev = id
		packets = append(packets, part)
		sequence.WriteString(strings.Join(part[1:4], "|") + "\n")
	}
	if lines.Err() != nil || len(packets) == 0 {
		t.Fatal("empty or incomplete host readback", lines.Err())
	}
	if cacheMode {
		// Pass only the ordered tuple/trace keys. No classifications, packet
		// actions or VPP state enter the independent nDPI reference.
		cmd := exec.CommandContext(ctx, "/lab/l7.test", "-test.run", "^TestVPPHostReference$", "-test.v", "-test.timeout=30s")
		cmd.Stdin = strings.NewReader(sequence.String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Linux reference: %v %.1400s", err, out)
		}
		t.Log(string(out))
	}
	checked := 0
	var linux struct {
		Frames   []string
		Last     map[int]string
		Cache    [][4]int
		Fallback map[int][3]int
	}
	raw, err := os.ReadFile("/run/gfw-fast/linux-hosts.json")
	if err != nil || json.Unmarshal(raw, &linux) != nil || len(linux.Last) != flowCount || len(linux.Frames) > 2048 {
		t.Fatal("missing or malformed Linux profile evidence")
	}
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
		if err != nil || decisions[port] != "" || wantDecisions[port] == "" || parts[3] != wantDecisions[port] || linux.Last[port] != parts[2] {
			t.Fatalf("wrong Linux profile decision %s", line)
		}
		decisions[port] = parts[3]
	}
	if len(decisions) != len(wantDecisions) {
		t.Fatal("missing Linux matches")
	}
	var cache *profileCacheCheck
	if cacheMode {
		cache = readProfileCache(t, linux.Frames, linux.Cache, decisions)
		if defaults {
			cache.checkDefaults(t, linux.Fallback, order)
		}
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
	if len(shadow) != flowCount {
		t.Fatalf("host receipts got %d want %d", len(shadow), flowCount)
	}
	for _, part := range packets {
		key := strings.Join(part[1:4], "|")
		if frames[key] <= 0 {
			t.Fatalf("unexpected profile packet %s", key)
		}
		if frames[key]--; frames[key] == 0 {
			delete(frames, key)
		}
		if cache != nil {
			cache.packet(t, part[0], key, part[1], part[2])
		}
		proposed, ok := shadow[part[0]]
		if !ok {
			continue
		}
		port, err := strconv.Atoi(part[1])
		valid := port >= 8100 && port <= 8117 && port%10 <= 7 || order != "" && (port >= 8120 && port <= 8131 || port >= 8140 && port <= 8151)
		valid = valid || defaults && (port >= 8132 && port <= 8135 || port >= 8152 && port <= 8155)
		if err != nil || part[2] != "8444" || linux.Last[port] != part[3] || !valid {
			t.Fatalf("wrong host packet %s", key)
		}
		http, outcome := 0, 2
		if port < 8110 || port >= 8120 && port <= 8135 {
			http = 1
		}
		if port == 8107 || port == 8133 || port == 8152 {
			outcome = 3
		} // no Host
		if port == 8117 || port == 8155 {
			outcome = 4
		} // ECH
		result := decisions[port]
		if result == "" {
			result = "0|0|-|-"
			if order != "" {
				if port == 8131 && !defaults {
					result += "|5|-|-"
				} else {
					result += "|0|-|-"
				}
			}
		}
		active := revision
		if cacheMode && port > 8142 {
			active = 218
		}
		want := fmt.Sprintf("%d|profiles|%d|%d|%d|%s", active, port, http, outcome, result)
		if part[4] != profileTLSAlert(port) {
			t.Fatalf("ET alerts for profile port %d got %q", port, part[4])
		}
		if proposed != want {
			t.Fatalf("host shadow mismatch %s want %s", proposed, want)
		}
		delete(shadow, part[0])
		delete(linux.Last, port)
		checked++
	}
	if len(frames) != 0 || len(linux.Last) != 0 || checked != flowCount {
		t.Fatalf("host readback missing=%d unverified=%d", len(frames), len(linux.Last))
	}
	if cache != nil {
		cache.verify(t)
	}
	if defaults {
		t.Logf("host shadow receipts revision=217 frames=%d flows=48 http=15 tls=17 negative=16 deferred=0 differences=0 order=%s", len(linux.Frames), order)
		return
	}
	if order != "" {
		t.Logf("host shadow receipts revision=%d frames=%d flows=40 http=15 tls=16 negative=8 deferred=1 differences=0 order=%s", revision, len(linux.Frames), order)
		return
	}
	t.Logf("host shadow receipts revision=215 frames=%d flows=16 http=5 tls=5 negative=6 differences=0", len(linux.Frames))
}

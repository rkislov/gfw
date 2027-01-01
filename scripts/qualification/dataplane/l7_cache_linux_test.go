package bench

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// All comparisons below use packet receipts rather than aggregate flow counts.
// The key is the captured client tuple and IP header trace. Preserve multiplicity.
type profileCacheCheck struct {
	linux                                   map[string][][4]int
	native                                  map[uint64][9]uint64
	decisions                               map[int]string
	birth, origin                           map[int]uint64
	closed                                  map[int]bool
	frames, waiting, first, negative, stale int
	reuse, data                             [2]int
	payload                                 [2]map[int]bool
	fallback                                map[int][3]int
	samples                                 map[int]int
	defaultHits                             [2]int
	defaultDrop, defaultLog                 int
}

// Independent fixture expectations. Sample numbers themselves come from
// Linux and must agree with the exact WAL sequence on either direction.
func (c *profileCacheCheck) checkDefaults(t *testing.T, fallback map[int][3]int, order string) {
	t.Helper()
	want := map[int]int{
		8130: 6, 8132: 6, 8133: 6,
		8115: 7, 8116: 7, 8117: 7, 8150: 7, 8152: 7, 8153: 7,
		8105: 8, 8106: 8, 8131: 8, 8134: 8,
		8107: 9, 8135: 9, 8154: 9,
	}
	if len(fallback) != len(want) {
		t.Fatalf("missing default decisions %v", fallback)
	}
	for port, reason := range want {
		action := 2
		if reason >= 8 && ((port < 8142) == (order == "services")) {
			action = 3
		}
		entry := fallback[port]
		if entry[0] != action || entry[1] != reason || entry[2] < 4 || entry[2] > 12 || (entry[2] == 12) != (reason == 9) || c.decisions[port] != "" {
			t.Fatalf("unexpected Linux default port=%d got=%v want action=%d reason=%d", port, entry, action, reason)
		}
		if action == 3 {
			c.defaultDrop++
		} else {
			c.defaultLog++
		}
	}
	c.fallback = fallback
	c.samples = map[int]int{}
}

func readProfileCache(t *testing.T, frames []string, metadata [][4]int, decisions map[int]string) *profileCacheCheck {
	t.Helper()
	if len(metadata) != len(frames) || len(frames) == 0 {
		t.Fatal("missing packet-level Linux cache observations")
	}
	c := &profileCacheCheck{linux: map[string][][4]int{}, native: map[uint64][9]uint64{}, decisions: decisions,
		birth: map[int]uint64{}, origin: map[int]uint64{}, closed: map[int]bool{}, payload: [2]map[int]bool{{}, {}}}
	for i, s := range frames {
		cols := strings.SplitN(s, "|", 4)
		key := strings.Join(cols[:3], "|")
		c.linux[key] = append(c.linux[key], metadata[i])
	}
	raw, err := os.ReadFile("/run/gfw-fast/cache-shadow")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) != 10 {
			t.Fatalf("invalid cache receipt %.150q", line)
		}
		var v [10]uint64
		for j, s := range fields {
			v[j], err = strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, exists := c.native[v[0]]; exists || v[0] == 0 {
			t.Fatal("duplicate or empty cache serial")
		}
		c.native[v[0]] = [9]uint64(v[1:])
	}
	if len(c.native) != len(frames) {
		t.Fatalf("cache records=%d capture=%d", len(c.native), len(frames))
	}
	return c
}

func (c *profileCacheCheck) packet(t *testing.T, id, key, sport, dport string) {
	t.Helper()
	serial, err := strconv.ParseUint(id, 10, 64)
	got, ok := c.native[serial]
	if err != nil || !ok || len(c.linux[key]) == 0 {
		t.Fatalf("cache serial %q missing for %s", id, key)
	}
	delete(c.native, serial)
	meta := c.linux[key][0]
	c.linux[key] = c.linux[key][1:]
	side := 0
	if sport == "8444" {
		side = 1
		sport = dport
	}
	port, err := strconv.Atoi(sport)
	if err != nil || c.closed[port] {
		t.Fatalf("invalid or closed cache tuple %s", key)
	}
	if meta[3] == 1 {
		if side != 0 || c.birth[port] != 0 {
			t.Fatalf("unexpected SYN %s", key)
		}
		c.birth[port] = serial
	}
	if c.birth[port] == 0 {
		t.Fatalf("cache record before SYN %s", key)
	}
	if c.samples != nil {
		c.samples[port]++
	}
	want := [9]uint64{uint64(meta[0]), c.birth[port], 0, uint64(side), got[4], uint64(meta[1])}
	if got[4] > 1 {
		t.Fatal("invalid close bit")
	}
	if got[4] == 1 {
		c.closed[port] = true
	}
	switch meta[1] {
	case 0:
		c.waiting++
	case 1, 2:
		fallback, unmatched := c.fallback[port]
		if meta[1] == 1 {
			if c.origin[port] != 0 || (!unmatched && (side != 0 || meta[2] != 1)) || (unmatched && c.samples[port] != fallback[2]) {
				t.Fatal("decision without unique client payload")
			}
			c.origin[port] = serial
			c.first++
		} else {
			if c.origin[port] == 0 || c.origin[port] >= serial {
				t.Fatal("cache hit without earlier decision")
			}
			c.reuse[side]++
			if meta[2] == 1 {
				c.payload[side][port] = true
				c.data[side]++
			}
		}
		want[2] = c.origin[port]
		if unmatched {
			want[7], want[8] = uint64(fallback[0]), uint64(fallback[1])
			if meta[1] == 2 {
				c.defaultHits[side]++
			}
			break
		}
		parts := strings.Split(c.decisions[port], "|")
		if len(parts) != 7 {
			t.Fatalf("Linux decision missing on %s", key)
		}
		for i, idx := range []int{0, 1, 4} {
			want[6+i], err = strconv.ParseUint(parts[idx], 10, 8)
			if err != nil {
				t.Fatal(err)
			}
		}
	case 3:
		c.negative++
	case 4:
		if port != 8142 || meta[0] != 218 || c.origin[port] == 0 {
			t.Fatal("unexpected retired connection")
		}
		c.stale++
		if c.fallback != nil {
			want[7], want[8] = 3, 10
		}
	default:
		t.Fatal("invalid phase")
	}
	if got != want {
		t.Fatalf("L7 cache mismatch id=%s packet=%s got=%v want=%v", id, key, got, want)
	}
	c.frames++
}

func (c *profileCacheCheck) verify(t *testing.T) {
	t.Helper()
	flows, first, negative := 40, 31, c.negative >= 9
	if c.fallback != nil {
		flows, first, negative = 48, 48, c.negative == 0
	}
	if len(c.native) != 0 || len(c.birth) != flows || len(c.closed) != flows || c.first != first || c.stale < 2 || !negative || c.waiting < flows*3 {
		t.Fatalf("incomplete cache evidence packets=%d start=%d close=%d matched=%d stale=%d waiting=%d", c.frames, len(c.birth), len(c.closed), c.first, c.stale, c.waiting)
	}
	for _, v := range c.linux {
		if len(v) > 0 {
			t.Fatal("Linux frame missing from ClickHouse")
		}
	}
	for port := range c.decisions {
		if !c.payload[1][port] || (port != 8142 && !c.payload[0][port]) {
			t.Fatalf("missing continuation payload port=%d", port)
		}
	}
	if c.fallback != nil {
		for port := range c.fallback {
			if c.origin[port] == 0 || port != 8107 && (!c.payload[1][port] || !c.payload[0][port]) {
				t.Fatalf("missing bidirectional default payload on %d", port)
			}
		}
		t.Logf("default receipts frames=%d http=3 tls=6 unknown=4 budget=3 drop=%d log=%d hits_out=%d hits_in=%d retired_drop=%d ech=2 differences=0",
			c.frames, c.defaultDrop, c.defaultLog, c.defaultHits[0], c.defaultHits[1], c.stale)
	}
	t.Logf("cache receipts frames=%d syn=%d closed=%d first=%d wait=%d no_group=%d expired=%d hits_out=%d hits_in=%d payload_out=%d payload_in=%d differences=0",
		c.frames, flows, flows, c.first, c.waiting, c.negative, c.stale, c.reuse[0], c.reuse[1], c.data[0], c.data[1])
}

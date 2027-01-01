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
		if meta[1] == 1 {
			if side != 0 || c.origin[port] != 0 || meta[2] != 1 {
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
		parts := strings.Split(c.decisions[port], "|")
		if len(parts) != 7 {
			t.Fatalf("Linux decision missing on %s", key)
		}
		want[2] = c.origin[port]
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
	if len(c.native) != 0 || len(c.birth) != 40 || len(c.closed) != 40 || c.first != 31 || c.stale < 2 || c.negative < 9 || c.waiting < 120 {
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
	t.Logf("cache receipts frames=%d syn=40 closed=40 first=31 wait=%d no_group=%d expired=%d hits_out=%d hits_in=%d payload_out=%d payload_in=%d differences=0",
		c.frames, c.waiting, c.negative, c.stale, c.reuse[0], c.reuse[1], c.data[0], c.data[1])
}

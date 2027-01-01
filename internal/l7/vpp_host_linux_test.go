package l7

import (
	"bufio"
	"bytes"
	"container/list"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

// A LAN capture can see the next outgoing segment before the preceding
// inbound ACK. Replay the two FIFO streams in gateway order. Require every
// trace, including exact repetitions, and reject any same-side reordering.
type profilePacket struct {
	key string
	ip  []byte
	now time.Time
}

func gatewayOrder(p []profilePacket, keys []string) (int, error) {
	if len(p) == 0 || len(p) != len(keys) {
		return 0, fmt.Errorf("pcap=%d journal=%d", len(p), len(keys))
	}
	var streams [2][]profilePacket
	for _, f := range p {
		side := 0
		if strings.HasPrefix(f.key, "8444|") {
			side = 1
		}
		streams[side] = append(streams[side], f)
	}
	moved := 0
	for i, key := range keys {
		side := 0
		if strings.HasPrefix(key, "8444|") {
			side = 1
		}
		q := streams[side]
		if len(q) == 0 || q[0].key != key {
			return 0, fmt.Errorf("unexpected packet %d key=%s", i, key)
		}
		if p[i].key != key {
			moved++
		}
		// Keep the capture clock monotonic while interleaving directions.
		p[i].key, p[i].ip = key, q[0].ip
		streams[side] = q[1:]
	}
	return moved, nil
}

func TestGatewayOrder(t *testing.T) {
	f := func(k string, n byte) profilePacket { return profilePacket{k, []byte{n}, time.Unix(int64(n), 0)} }
	a, b, c := "8115|8444|a", "8115|8444|b", "8444|8115|c"
	frames := []profilePacket{f(a, 1), f(b, 2), f(c, 3), f(c, 4)}
	for _, keys := range [][]string{{a, c, b}, {b, a, c, c}, {a, c, c, c}, {a, c, b, "extra"}} {
		if _, err := gatewayOrder(append([]profilePacket(nil), frames...), keys); err == nil {
			t.Fatalf("accepted %v", keys)
		}
	}
	n, err := gatewayOrder(frames, []string{a, c, b, c})
	if err != nil || n != 2 || frames[1].ip[0] != 3 || frames[1].now.Unix() != 2 || frames[2].ip[0] != 2 || frames[3].ip[0] != 4 {
		t.Fatalf("bad interleave %v %v %d", frames, err, n)
	}
}

func TestRetiredVPPLabel(t *testing.T) {
	s := shard{Engine: &Engine{}}
	for i := range 2 {
		if i == 1 {
			s.Sync(map[uint64]Binding{})
		}
		s.mark = 0x4c370001
		if s.handleLabel(frame{label: 217}, time.Now(), nil) || s.mark != 0 || s.faults.Load() != uint64(i+1) {
			t.Fatal("retired label was not dropped cleanly")
		}
	}
}

// TestVPPHostReference is run only in the isolated lab by vpp-memif.sh.
// Drive the real Linux shard and nDPI worker on the LAN capture. Preserve
// repeated TCP frames and identify the first decision by its packet trace.
func TestVPPHostReference(t *testing.T) {
	if os.Getenv("GFW_LAB_L7_HOSTS") != "1" || os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_DIRECT_LAB") != "1" {
		t.Skip("requires isolated VPP controls")
	}
	b, err := os.ReadFile("/run/gfw-fast/policy-linux-profiles")
	if err != nil {
		t.Fatal(err)
	}
	var policy Policy
	if err = json.Unmarshal(b, &policy); err != nil {
		t.Fatal(err)
	}
	if err = policy.Validate(); err != nil {
		t.Fatal(err)
	}
	mixed := os.Getenv("GFW_LAB_L7_APPS") != ""
	revision, flows, expected := 215, 16, 10
	if mixed {
		revision, flows, expected = 216, 40, 31
	}
	cacheMode := os.Getenv("GFW_LAB_L7_CACHE") == "1"
	defaults := os.Getenv("GFW_LAB_L7_DEFAULTS") == "1"
	if defaults {
		flows, expected = 48, 32
	}
	// Action, decision reason and first classified sample for non-group flows.
	fallback := map[int][3]int{}
	var retired uint64
	if cacheMode {
		revision = 217
	}
	s := shard{Engine: &Engine{}, cache: map[flowKey]*list.Element{}}
	current := uint64(revision)
	binding := Binding{ID: "profiles", Revision: int64(revision), Policy: &policy}
	s.Sync(map[uint64]Binding{current: binding})
	labels := map[int]uint64{}
	// One metadata item per captured frame in the same order as Frames.
	var cache [][4]int
	defer func() {
		if s.worker != nil {
			s.worker.close()
		}
	}()
	b, err = os.ReadFile("/tmp/gfw-profiles.pcap")
	if err != nil {
		t.Fatal(err)
	}
	le, be := binary.LittleEndian, binary.BigEndian
	if len(b) < 24 || le.Uint32(b) != 0xa1b2c3d4 || le.Uint32(b[20:]) != 1 {
		t.Fatal("invalid capture")
	}
	var frames []string
	last := map[int]string{}
	matched := map[int]bool{}
	var packets []profilePacket
	for p := b[24:]; len(p) > 0; {
		if len(p) < 16 || len(packets) >= 2048 {
			t.Fatal("invalid packet count or header")
		}
		size := int(le.Uint32(p[8:]))
		if size < 54 || size > 1514 || le.Uint32(p[12:]) != uint32(size) || size > len(p)-16 {
			t.Fatal("bad frame size")
		}
		now := time.Unix(int64(le.Uint32(p)), int64(le.Uint32(p[4:]))*1000)
		ip := p[30 : 16+size]
		if be.Uint16(p[28:]) != 0x800 || ip[0] != 0x45 || ip[9] != 6 || int(be.Uint16(ip[2:])) != len(ip) {
			t.Fatal("not a TCP frame")
		}
		p = p[16+size:]
		key := fmt.Sprintf("%d|%d|%s", be.Uint16(ip[20:]), be.Uint16(ip[22:]), traffic.HeaderTrace(ip))
		packets = append(packets, profilePacket{key, ip, now})
	}
	if cacheMode {
		input := bufio.NewScanner(os.Stdin)
		var keys []string
		for input.Scan() {
			if len(keys) >= 2048 {
				t.Fatal("too many journal keys")
			}
			keys = append(keys, input.Text())
		}
		if err := input.Err(); err != nil {
			t.Fatal(err)
		}
		moved, err := gatewayOrder(packets, keys)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("Linux replay order=wal frames=%d moved=%d", len(keys), moved)
	}
	for _, p := range packets {
		now, ip := p.now, p.ip
		tcp := ip[20:]
		hdr := int(tcp[12]>>4) * 4
		src, dst := int(be.Uint16(tcp)), int(be.Uint16(tcp[2:]))
		reply := src == 8444
		client, server := src, dst
		if reply {
			client, server = dst, src
		}
		base := client >= 8100 && client <= 8117 && client%10 <= 7
		service := mixed && (client >= 8120 && client <= 8131 || client >= 8140 && client <= 8151)
		service = service || defaults && (client >= 8132 && client <= 8135 || client >= 8152 && client <= 8155)
		if server != 8444 || !(base || service) || hdr < 20 || hdr > len(tcp) {
			t.Fatal("bad profile tuple")
		}
		trace := traffic.HeaderTrace(ip)
		if trace == "" {
			t.Fatal("missing packet trace")
		}
		payload := tcp[hdr:]
		continuation := cacheMode && !reply && (bytes.HasPrefix(payload, []byte("HEAD /again ")) || bytes.Equal(payload, []byte{23, 3, 3, 0, 3, 0x44, 0x55, 0x66}))
		if !reply && len(payload) > 0 && !continuation {
			last[client] = trace
		}
		syn := tcp[13]&0x12 == 2
		if syn {
			labels[client] = current
		}
		if labels[client] == 0 {
			t.Fatal("flow without initial SYN")
		}
		if client == 8142 && continuation && current == 217 {
			next, err := os.ReadFile("/run/gfw-fast/policy-linux-profiles-next")
			var replacement Policy
			if err != nil || json.Unmarshal(next, &replacement) != nil || replacement.Validate() != nil {
				t.Fatal("invalid next policy")
			}
			staged := Binding{ID: "profiles", Revision: 218, Policy: &replacement}
			// Mirror staging and retirement in agent.syncL7. A packet with
			// the retired label can no longer hit the old Linux entry.
			s.Sync(map[uint64]Binding{217: binding, 218: staged})
			current = 218
			s.Sync(map[uint64]Binding{current: staged})
		}
		f := frame{label: labels[client], packet: ip, reply: reply, event: traffic.Event{Protocol: 6, FlowID: strconv.Itoa(client)}}
		data, start := 0, 0
		if len(payload) > 0 {
			data = 1
		}
		if syn {
			start = 1
		}
		d := (*s.table.Load())[f.label]
		var class Class
		pass := s.handleLabel(f, now, &class)
		if d == nil {
			retired++
			if !cacheMode || client != 8142 || current != 218 || !matched[client] || pass || s.mark != 0 || s.faults.Load() != retired {
				t.Fatal("unexpected retired label")
			}
			cache = append(cache, [4]int{int(current), 4, data, start})
			frames = append(frames, fmt.Sprintf("%d|%d|%s|-", src, dst, trace))
			continue
		}
		wasMatched := matched[client]
		v := s.cache[flowKey{f.label, f.event.FlowID}].Value.(*entry)
		if pass != (!v.done || v.result.action != "drop") || s.faults.Load() != retired {
			t.Fatal("classifier failure")
		}
		// The host-only projection has no default verdict. Preserve that distinction
		// if nDPI recognizes a generic protocol or its sample budget expires.
		proposal := "-"
		if v.done && v.result.name != "" && !matched[client] {
			for i, g := range d.Policy.Groups {
				if v.result.name == g.Name {
					proposal = fmt.Sprintf("%d|%d|%s|%s", i+1, map[string]int{"allow": 1, "log": 2, "drop": 3}[v.result.action], class.App, g.Name)
					if mixed {
						switch {
						case len(g.HostSuffixes) != 0:
							proposal += "|1|-|-"
						case matches(g.Apps, class.App):
							proposal += "|2|" + class.Master + "|" + class.Category
						case matches(g.Apps, class.Master):
							proposal += "|4|" + class.Master + "|" + class.Category
						case matches(g.Categories, class.Category):
							proposal += "|3|" + class.Master + "|" + class.Category
						default:
							t.Fatal("selected group without an application, category or domain")
						}
					}
				}
			}
			if reply || proposal == "-" || last[client] != trace {
				t.Fatal("unexpected decision packet")
			}
			matched[client] = true
		}
		if cacheMode {
			phase := 0
			switch {
			case wasMatched:
				if !v.done || v.result.name == "" || class.App != "" {
					t.Fatal("Linux cache was not reused")
				}
				phase = 2
			case matched[client]:
				phase = 1
			case defaults && v.done:
				action := map[string]int{"log": 2, "drop": 3}[v.result.action]
				if v.result.name != "" || action == 0 {
					t.Fatal("invalid default verdict")
				}
				if old, ok := fallback[client]; ok {
					if old[0] != action || old[2] != int(v.samples) || class != (Class{}) {
						t.Fatal("Linux default changed")
					}
					phase = 2
					break
				}
				reason := 0
				switch class {
				case Class{App: "HTTP", Category: "Web"}:
					reason = 6
				case Class{App: "TLS", Category: "Web"}:
					reason = 7
				case Class{App: "Unknown"}:
					reason = 8
					if v.samples == budget {
						reason = 9
					}
				default:
					t.Fatalf("uncompared fallback class %+v on %d", class, client)
				}
				fallback[client] = [3]int{action, reason, int(v.samples)}
				phase = 1
			case defaults:
				// Linux can continue classification after a nameless probe.
			case v.probe.finished:
				phase = 3 // only absence of a group is compared
			}
			cache = append(cache, [4]int{int(current), phase, data, start})
		}
		frames = append(frames, fmt.Sprintf("%d|%d|%s|%s", src, dst, trace, proposal))
	}
	if len(last) != flows || len(matched) != expected || s.buffered != 0 || defaults && len(fallback) != flows-expected {
		t.Fatalf("host coverage streams=%d matches=%d buffered=%d", len(last), len(matched), s.buffered)
	}
	if cacheMode && (current != 218 || len(cache) != len(frames)) {
		t.Fatal("missing policy switch or replay frames")
	}
	out, err := json.Marshal(struct {
		Frames   []string
		Last     map[int]string
		Cache    [][4]int
		Fallback map[int][3]int
	}{frames, last, cache, fallback})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("/run/gfw-fast/linux-hosts.json", out, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Linux nDPI host reference frames=%d flows=%d matched=%d", len(frames), flows, expected)
}

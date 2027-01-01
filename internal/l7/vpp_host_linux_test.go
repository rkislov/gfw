package l7

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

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
	d := prepare(Binding{ID: "profiles", Revision: int64(revision), Policy: &policy})
	s := shard{Engine: &Engine{}, cache: map[flowKey]*list.Element{}}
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
	for p := b[24:]; len(p) > 0; {
		if len(p) < 16 || len(frames) >= 2048 {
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
		if server != 8444 || !(base || service) || hdr < 20 || hdr > len(tcp) {
			t.Fatal("bad profile tuple")
		}
		trace := traffic.HeaderTrace(ip)
		if trace == "" {
			t.Fatal("missing packet trace")
		}
		if !reply && len(tcp) > hdr {
			last[client] = trace
		}
		f := frame{label: uint64(revision), packet: ip, reply: reply, event: traffic.Event{Protocol: 6, FlowID: strconv.Itoa(client)}}
		var class Class
		pass := s.handleObserved(f, d, now, &class)
		v := s.cache[flowKey{f.label, f.event.FlowID}].Value.(*entry)
		if v.done && pass != (v.result.action != "drop") || s.faults.Load() != 0 {
			t.Fatal("classifier failure")
		}
		// The host-only projection has no default verdict. Preserve that distinction
		// if nDPI recognizes a generic protocol or its sample budget expires.
		proposal := "-"
		if v.done && v.result.name != "" && !matched[client] {
			for i, g := range policy.Groups {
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
		frames = append(frames, fmt.Sprintf("%d|%d|%s|%s", src, dst, trace, proposal))
	}
	if len(last) != flows || len(matched) != expected || s.buffered != 0 {
		t.Fatalf("host coverage streams=%d matches=%d buffered=%d", len(last), len(matched), s.buffered)
	}
	out, err := json.Marshal(struct {
		Frames []string
		Last   map[int]string
	}{frames, last})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("/run/gfw-fast/linux-hosts.json", out, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Linux nDPI host reference frames=%d flows=%d matched=%d", len(frames), flows, expected)
}

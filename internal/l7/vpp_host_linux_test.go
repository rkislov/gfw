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
	d := prepare(Binding{ID: "profiles", Revision: 215, Policy: &policy})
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
		if server != 8444 || client < 8100 || client > 8117 || client%10 > 7 || hdr < 20 || hdr > len(tcp) {
			t.Fatal("bad profile tuple")
		}
		trace := traffic.HeaderTrace(ip)
		if trace == "" {
			t.Fatal("missing packet trace")
		}
		if !reply && len(tcp) > hdr {
			last[client] = trace
		}
		f := frame{label: 215, packet: ip, reply: reply, event: traffic.Event{Protocol: 6, FlowID: strconv.Itoa(client)}}
		pass := s.handle(f, d, now)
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
					proposal = fmt.Sprintf("%d|%d|%s|%s", i+1, map[string]int{"allow": 1, "log": 2, "drop": 3}[v.result.action], g.Apps[0], g.Name)
				}
			}
			if reply || proposal == "-" || last[client] != trace {
				t.Fatal("unexpected decision packet")
			}
			matched[client] = true
		}
		frames = append(frames, fmt.Sprintf("%d|%d|%s|%s", src, dst, trace, proposal))
	}
	if len(last) != 16 || len(matched) != 10 || s.buffered != 0 {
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
	t.Logf("Linux nDPI host reference frames=%d flows=16 matched=10", len(frames))
}

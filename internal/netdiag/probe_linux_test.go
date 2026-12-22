package netdiag

import (
	"context"
	"encoding/binary"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestHopMatchesOnlySentEcho(t *testing.T) {
	dst := netip.MustParseAddr("192.0.2.1")
	b := make([]byte, 28)
	b[0], b[9], b[20] = 0x45, 1, 8
	copy(b[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(b[24:], 75)
	binary.BigEndian.PutUint16(b[26:], 1)
	m := icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: b}}
	packet, err := m.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	hop := netip.MustParseAddr("192.0.2.254")
	if matchReply(packet, 1, hop, dst, 75, 1, nil) != "hop" || matchReply(packet, 1, hop, dst, 76, 1, nil) != "" || quotedEcho(b, hop, 75, 1) || quotedEcho(b[:27], dst, 75, 1) {
		t.Fatal("incorrect ICMP correlation")
	}
}
func TestLocalAgentNetwork(t *testing.T) {
	if os.Getenv("GFW_NETDIAG_LAB") != "1" {
		t.Skip("requires isolated Linux network with CAP_NET_RAW")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	snapshot, err := Run(ctx, Request{Tool: "report"})
	if err != nil || len(snapshot.Interfaces) == 0 || len(snapshot.Routes) == 0 || len(snapshot.Warnings) != 0 {
		t.Fatal(err, snapshot)
	}
	t.Log("interfaces", snapshot.Interfaces, "routes", len(snapshot.Routes), "neighbors", len(snapshot.Neighbors))
	for _, ip := range []string{"127.0.0.1", "::1"} {
		for _, tool := range []string{"ping", "traceroute"} {
			t.Run(ip+tool, func(t *testing.T) {
				r, err := Run(ctx, Request{Tool: tool, Target: ip, Interface: "lo", Count: 1})
				if err != nil || len(r.Steps) != 1 || r.Steps[0].Status != "reply" || r.Steps[0].Address != ip {
					t.Fatal(err, r)
				}
				t.Log(r.Steps)
			})
		}
	}
	if _, err := Run(ctx, Request{Tool: "ping", Target: "127.0.0.1", Interface: "missing", Count: 1}); err == nil {
		t.Fatal("silent fallback")
	}
}

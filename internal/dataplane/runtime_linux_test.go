package dataplane

import (
	"context"
	"github.com/rkislov/gfw/internal/policy"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestTransitLab(t *testing.T) {
	if os.Getenv("GFW_FAST_LAB") != "1" {
		t.Skip("requires isolated gfw-fast lab")
	}
	for _, engine := range []string{"af-packet", "af-xdp", "masquerade", "snat", "dpdk-null"} {
		t.Run(engine, func(t *testing.T) {
			for _, ns := range []string{"gfw-left", "gfw-right"} {
				if err := exec.Command("ip", "-n", ns, "neigh", "flush", "all").Run(); err != nil {
					t.Fatal(err)
				}
			}
			c := transit()
			c.Engine = engine
			if engine == "masquerade" || engine == "snat" {
				c.Engine = "af-packet"
				n := policy.NAT{ID: "nat1", Name: "NAT", SourceZone: "lan", DestinationZone: "wan", Type: engine, Enabled: true, Protocol: "any"}
				if engine == "snat" {
					n.TranslatedAddress = "198.51.100.3"
				}
				c.Policy.NAT = []policy.NAT{n}
			}
			c.Policy.Rules[0].Protocol = "icmp"
			c.Policy.Rules[0].DestinationPort = 0
			p, e := Compile(c)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			e = run(ctx, c, p, func(ctx context.Context) error {
				out, e := ctl(ctx, "show interface")
				t.Log(out)
				if e != nil || !strings.Contains(out, p.Ports[1]) {
					t.Fatal(out, e)
				}
				if engine == "dpdk-null" {
					return nil
				}
				ping := func(ns, addr string) error {
					b, e := exec.CommandContext(ctx, "ip", "netns", "exec", ns, "ping", "-c", "3", "-i", "0.2", "-W", "1", addr).CombinedOutput()
					t.Log(string(b))
					return e
				}
				if ping("gfw-right", "192.0.2.2") == nil {
					t.Error("unsolicited reverse traffic passed")
				}
				if ping("gfw-left", "198.51.100.2") != nil {
					t.Error("forward failed")
				}
				for _, cmd := range []string{"show interface", "show errors", "show nat44 sessions", "show acl-plugin acl"} {
					s, _ := ctl(ctx, cmd)
					t.Log(s)
					if cmd == "show nat44 sessions" && len(c.Policy.NAT) > 0 {
						want := "198.51.100.1"
						if engine == "snat" {
							want = "198.51.100.3"
						}
						if !strings.Contains(s, "o2i "+want+" proto ICMP") {
							t.Error("wrong translation", want)
						}
					}
				}
				return nil
			})
			if e != nil {
				t.Fatal(e)
			}
		})
	}
}

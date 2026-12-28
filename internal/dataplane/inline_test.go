package dataplane

import (
	"github.com/rkislov/gfw/internal/policy"
	"strings"
	"testing"
)

func TestInlineParity(t *testing.T) {
	c := policy.Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	s := policy.Safety{LANInterface: "lan0", ManagementPort: 8443}
	a, err := CompileInline("linux", c, s, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"vpp", "dpdk"} {
		b, err := CompileInline(mode, c, s, 1)
		if err != nil || b.NFT != a.NFT || !strings.Contains(b.NFT, "priority -5; policy drop;") || strings.Contains(b.NFT, "bypass") {
			t.Fatal(mode, err, b.NFT)
		}
		for _, cmd := range b.Commands {
			if strings.Contains(cmd, "lan") && strings.Contains(cmd, "wan") {
				t.Fatal(cmd)
			}
		}
	}
	c.Flowtable = &policy.FlowConfig{Interfaces: []string{"lan0", "wan0"}}
	if _, err := CompileInline("vpp", c, s, 1); err == nil {
		t.Fatal("flowtable accepted")
	}
}

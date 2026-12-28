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

func TestEgressPlans(t *testing.T) {
	c := policy.Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	a, e := CompilePortACL([]policy.Rule{aclRule("one", 53, "drop")})
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"linux", "vpp", "dpdk"} {
		p, err := CompileInline(mode, c, policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.WithACLs(a, nil); err == nil {
			t.Fatal("missing reply policy")
		}
		plan, err := p.WithACLs(a, a)
		if err != nil || !strings.HasPrefix(plan.NFT, p.NFT) {
			t.Fatal(mode, err)
		}
		if mode == "linux" {
			if !strings.Contains(plan.NFT, "@udp_lan0") || !strings.Contains(plan.NFT, "@udp_wan0") {
				t.Fatal("missing nft map")
			}
		} else if len(plan.Egress) != 2 || plan.Egress[1].Count != 4 || plan.Egress[1].Attach != "set acl-plugin interface host-lanf input acl 1" || !strings.Contains(plan.Startup, "acl_plugin.so { enable }") {
			t.Fatal(plan.Egress)
		}
		if _, err = plan.WithACLs(a, a); err == nil {
			t.Fatal("duplicate ACL")
		}
	}
}

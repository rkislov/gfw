package dataplane

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
)

func testIPSChain(expr ...string) []byte {
	s := `{"nftables":[{"chain":{"family":"inet","table":"gfw_ips","name":"inspect","type":"filter","hook":"forward","prio":10,"policy":"drop"}}`
	for _, e := range expr {
		s += `,{"rule":{"family":"inet","table":"gfw_ips","chain":"inspect","expr":[` + e + `]}}`
	}
	return []byte(s + "]}")
}
func testIPSListener(n int) string { return fmt.Sprintf("%d 2446090906 0 2 65531 0 0 15090 1\n", n) }

const testIPSLabel = `{"match":{"op":"==","left":{"&":[{"ct":{"key":"label"}},{"|":[48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63]}]},"right":{"|":[50,52,54,56,57,58,62]}}},{"counter":{"packets":0,"bytes":0}},`

func TestIPSRequired(t *testing.T) {
	c := packetFixture()
	c.Inline.RequireIPS = true
	p, e := Compile(c)
	if e != nil || !p.RequireIPS {
		t.Fatal(e)
	}
	c = fabricFixture()
	c.Inline.RequireIPS = true
	if _, e := Compile(c); e == nil {
		t.Fatal("DPDK accepted IPS requirement")
	}
}
func TestIPSCheck(t *testing.T) {
	base := testIPSLabel + `{"queue":{"num":{"symhash":{"mod":4,"offset":44016}}}}`
	files := strings.NewReplacer("50,52", "50,51,52", "44016", "44048").Replace(base)
	raw := testIPSChain(base, files)
	layout, e := parseIPSLayout(raw)
	if e != nil {
		t.Fatal(e)
	}
	var proc string
	for _, first := range []int{44016, 44048} {
		for i := range 4 {
			if layout.ready(proc) == nil {
				t.Fatal("partial listeners")
			}
			proc += testIPSListener(first + i)
		}
	}
	if e = layout.ready(proc); e != nil {
		t.Fatal(e)
	}
	if layout.ready(strings.Replace(proc, "2446090906", "0", 1)) == nil {
		t.Fatal("missing peer")
	}
	for _, bad := range [][2]string{{"44016", "44020"}, {"44048", "44052"}, {"44048", "44049"}, {`"prio":10`, `"prio":11`}, {"forward", "input"}, {"filter", "nat"}, {"gfw_ips", "other"}, {"inspect", "wrong"}, {"inet", "ip"}, {"symhash", "numgen"}, {`"mod":4`, `"mod":5`}, {`"num":`, `"flags":["bypass"],"num":`}, {`"counter":`, `"accept":`}} {
		if _, e := parseIPSLayout([]byte(strings.Replace(string(raw), bad[0], bad[1], 1))); e == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, e := parseIPSLayout([]byte(strings.Replace(string(raw), `"policy":"drop"`, `"policy":"accept"`, 1))); e == nil {
		t.Fatal("accepted partial profile dispatch without a fallback")
	}
	l, e := parseIPSLayout(testIPSChain(`{"queue":{"num":43013}}`))
	if e != nil || l.ready(testIPSListener(43013)) != nil || l.ready(testIPSListener(43102)) == nil {
		t.Fatal(e)
	}
}
func TestIPSActiveProfiles(t *testing.T) {
	active := testIPSLabel + `{"queue":{"num":43104}}`
	inactive := strings.NewReplacer("50,52", "50,51,52", "43104", "43112").Replace(active)
	in := `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"@monitored"}},{"counter":null},{"queue":{"num":43013}}`
	out := `{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"@monitored"}},` + strings.Replace(in, "iifname", "oifname", 1)
	raw := testIPSChain(active, inactive, in, out)
	l, e := parseIPSLayout([]byte(strings.Replace(string(raw), `"policy":"drop"`, `"policy":"accept"`, 1)))
	if e != nil {
		t.Fatal(e)
	}
	c := policy.Default()
	c.PacketAudit = true
	c.Zones[0].Interfaces = []string{"lan0"}
	c.Rules = []policy.Rule{{ID: "ok", Name: "ok", Enabled: true, Chain: "forward", Action: "accept", Family: "ipv4", Protocol: "tcp", Inspection: &inspection.Profile{Signatures: "policy", Files: "off"}}}
	nft, e := policy.CompileLogged(c, policy.Safety{LANInterface: "lan0", ManagementPort: 8443}, 1)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.bind(nft); e != nil {
		t.Fatal(e)
	}
	if e = l.ready(testIPSListener(43013) + testIPSListener(43104)); e != nil {
		t.Fatal(e)
	}
	if l.ready(testIPSListener(43013)) == nil || l.ready(testIPSListener(43104)) == nil {
		t.Fatal("missing active or base IPS listener")
	}
}

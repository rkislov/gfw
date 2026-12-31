package agent

import (
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/policy"
)

func TestInspectionLayout(t *testing.T) {
	const audit = `table inet gfw {
	chain packet_audit {
		type filter hook forward priority -5; policy drop;
		counter queue to symhash mod 4 offset 43150
	}
}`
	const ips = `table inet gfw_ips {
	chain inspect {
		type filter hook forward priority 10; policy drop;
		ct label & (48 | 49 | 50 | 51 | 52 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63) == 50 | 52 | 54 | 56 | 57 | 58 | 62 counter queue to symhash mod 4 offset 44016 comment "inspected"
		ct label & (48 | 49 | 50 | 51 | 52 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63) == 50 | 51 | 52 | 54 | 56 | 57 | 58 | 62 counter queue to symhash mod 4 offset 44048 comment "files"
	}
}`
	for _, w := range []string{"2", "3", "4"} {
		if !inspectionLayoutOK(int(w[0]-'0'), strings.ReplaceAll(audit, "mod 4", "mod "+w), strings.ReplaceAll(ips, "mod 4", "mod "+w)) {
			t.Fatal("unrecognised lab chains", w)
		}
	}
	prod := "table inet gfw_ips {\n chain inspect {\n type filter hook forward priority filter + 10; policy accept;\n" +
		policy.InspectionMatch(inspection.All()[0]) + " counter return\n" +
		"iifname @monitored counter queue to symhash mod 4 offset 44000\n" +
		"iifname != @monitored oifname @monitored counter queue to symhash mod 4 offset 44000\n }\n}"
	if !inspectionLayoutOK(4, strings.Replace(audit, "-5", "filter - 5", 1), prod) {
		t.Fatal("unrecognised interface rules")
	}
	for _, change := range [][2]string{
		{"gfw_ips", "another_table"}, {"packet_audit", "other"}, {"hook forward", "hook input"},
		{"priority 10", "priority 15"}, {"priority -5", "priority 0"}, {"43150", "43151"},
		{"44048", "44052"}, {"44048", "44047"}, {"44016", "44020"},
		{"mod 4 offset 44016", "mod 3 offset 44016"}, {"symhash", "numgen random"},
		{"queue to symhash mod 4 offset 44048", "queue flags bypass to 44048-44051"},
		{"counter queue", "counter accept\ncounter queue"}, {"44016", "44016 bypass"},
		{"counter queue", "counter jump elsewhere"}, {"counter queue", "counter return"},
		{"counter queue", "counter queue num 44000 comment \"counter queue"},
	} {
		a := strings.Replace(audit, change[0], change[1], 1)
		b := strings.Replace(ips, change[0], change[1], 1)
		if inspectionLayoutOK(4, a, b) {
			t.Errorf("unsafe layout accepted: %q", change)
		}
	}
	for _, w := range []int{0, 1, 5, 8} {
		on, stop := watchInspectionLayout(w)
		stop()
		if on.Load() || inspectionLayoutOK(w, audit, ips) {
			t.Fatalf("unsupported audit width %d", w)
		}
	}
}

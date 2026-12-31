package dataplane

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

func TestStrictFabricHook(t *testing.T) {
	raw := `{"nftables":[{"chain":{"name":"packet_audit","type":"filter","hook":"forward","prio":-5,"policy":"drop"}},{"rule":{"chain":"packet_audit","expr":[{"counter":{}},{"queue":{"num":43150}}]}}]}`
	if !strictHook([]byte(raw)) {
		t.Fatal(raw)
	}
	for _, bad := range []string{strings.Replace(raw, "43150", "43150,\"flags\":[\"bypass\"]", 1), strings.Replace(raw, "-5", "0", 1), strings.Replace(raw, "drop", "accept", 1)} {
		if strictHook([]byte(bad)) {
			t.Fatal("failed open", bad)
		}
	}
}

// Runs only in the isolated L2 topology created by fabric.sh.
func TestFabricParity(t *testing.T) {
	if os.Getenv("GFW_FABRIC_TEST") != "isolated" || os.Getpid() != 1 {
		t.Skip("requires fabric.sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	run := func(command string, args ...string) string {
		c := exec.CommandContext(ctx, command, args...)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v %v %s", command, args, err, out)
		}
		return string(out)
	}
	rules := EgressRules{
		Addresses: []policy.AddressGroup{{ID: "nets", Name: "nets", Family: "ipv4", Networks: []string{"192.0.2.0/25", "192.0.2.128/25"}}},
		Services:  []policy.ServiceGroup{{ID: "pair", Name: "pair", Protocol: "tcp_udp", Ports: []string{"8000-8001"}}},
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		base := policy.Rule{Family: family, Enabled: true, LogRequired: true, Action: "accept", Chain: "forward"}
		reject := base
		reject.ID = family + "deny"
		reject.Name = reject.ID
		reject.Protocol = "udp"
		reject.DestinationPort = 8001
		reject.Action = "drop"
		allow := base
		allow.ID = family + "allow"
		allow.Name = allow.ID
		allow.Protocol = "any"
		allow.Service = "pair"
		icmp := base
		icmp.ID = family + "ping"
		icmp.Name = icmp.ID
		icmp.Protocol = "icmp"
		if family == "ipv4" {
			allow.SourceGroup = "nets"
			allow.Destination = "192.0.2.128/25"
		} else {
			icmp.Protocol = "icmpv6"
			allow.Destination = "2001:db8:1::/48"
		}
		allow.DestinationInvert = true
		rules.Rules = append(rules.Rules, reject, allow, icmp)
	}
	acl, err := CompileEgress(rules)
	if err != nil {
		t.Fatal(err)
	}
	nft, err := acl.NFT("eth0")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("/tmp/check.nft", "table inet audit_acl { chain denied { counter drop; }\n chain leg { type filter hook postrouting priority 110; policy accept; }\n}\n"+nft)
	run("bash", "/lab/fabric.sh", "inside")
	c, err := traffic.Open("/tmp/spool")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetAuditReady(true)
	stop, err := c.ServeVPP("/run/gfw-agent/vpp-audit")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	vpp := exec.CommandContext(ctx, "vpp", "-c", "/tmp/vpp.conf")
	vpp.Stderr = os.Stderr
	if err = vpp.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { vpp.Process.Kill(); vpp.Wait() }()
	for i := 0; i < 100; i++ {
		if _, e := os.Stat(Socket); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	threads, err := ctl(ctx, "show threads")
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyPins(threads, 1, []int{2, 3}, os.ReadFile); err != nil {
		t.Fatal(threads, err)
	}
	if err = verifyPins(threads, 1, []int{0, 3}, os.ReadFile); err == nil {
		t.Fatal("panel CPU accepted")
	}
	ctlOK := func(line, want string) {
		out, e := ctl(ctx, line)
		if e != nil || out != want {
			t.Fatal(line, out, e)
		}
	}
	for _, side := range []string{"fast0", "fast1"} {
		ctlOK("create host-interface name "+side+" v2 rx-size 2048 rx-per-block 8192", "host-"+side)
	}
	ctlOK("set interface l2 xconnect host-fast0 host-fast1", "")
	ctlOK("set interface l2 xconnect host-fast1 host-fast0", "")
	ctlOK("gfw audit host-fast1 host-fast0", "GFW audit enabled")
	plan := Plan{Activate: []string{"set interface state host-fast0 up", "set interface state host-fast1 up"}}
	check := func(stage string) {
		t.Log(stage, run("ip", "netns", "exec", "a", "python3", "-I", "/lab/fabric.py", "check"))
	}
	if err = attachFabric(ctx, plan); err != nil {
		t.Fatal(err)
	}
	check("nftables")
	run("ip", "netns", "exec", "a", "nft", "delete", "table", "inet", "audit_acl")
	ctlOK("set interface state host-fast0 down", "")
	// Feed VPP a currently active deny and a future deny that would
	// suppress DNS-like UDP probes if its schedule were dropped.
	future := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	for i := range rules.Rules {
		if rules.Rules[i].Action == "drop" {
			rules.Rules[i].Schedule = &policy.Schedule{Timezone: "UTC", EndMinute: 1440}
		}
	}
	skip := rules.Rules[0]
	skip.ID, skip.Name, skip.DestinationPort = "future", "future", 8000
	skip.Schedule = &policy.Schedule{Timezone: "UTC", EndMinute: 1440, NotBefore: &future}
	rules.Rules = append([]policy.Rule{skip}, rules.Rules...)
	acl, err = CompileEgress(rules)
	if err != nil {
		t.Fatal(err)
	}
	image, err := acl.policyImage()
	if err != nil {
		t.Fatal(err)
	}
	if err = loadModuleACL(ctx, "wan", image); err != nil {
		t.Fatal(err)
	}
	ctlOK("set interface state host-fast0 up", "")
	ctlOK("gfw return-only lan", "GFW return lan")
	ctlOK("show gfw audit return-only", "GFW return lan")
	run("ip", "netns", "exec", "a", "python3", "-I", "/lab/fabric.py", "unsolicited")
	check("GFW module")
	ctlOK("show gfw audit images", moduleImages(image, nil))
	ctlOK("show gfw audit", fmt.Sprintf("GFW audit wan %d lan 0", imageCount(image)))
	ctlOK("set interface state host-fast0 down", "")
	plan.Bindings = []ACLStep{{Side: "host-fast0", Create: acl.VPP(), Count: acl.count(), Attach: "set acl-plugin interface host-fast0 input acl 0"}}
	if err = attachFabric(ctx, plan); err != nil {
		t.Fatal(err)
	}
	check("VPP")
	if st := c.PacketAuditStats(); st.VPPEgress == 0 || st.RingFrames == 0 || st.RingRows != st.VPPEgress+st.VPPDenied || st.VPPErrors != 0 {
		t.Fatal(st)
	}
}

func TestRXPlacement(t *testing.T) {
	raw := "Thread 1 (vpp_wk_0):\n    host-fast0 queue 0 (interrupt)\n  node dpdk-input:\n    gfw0 queue 0 (polling)\n    gfw1 queue 0 (polling)\nThread 2 (vpp_wk_1):\n    host-fast1 queue 0 (interrupt)\n    gfw0 queue 1 (polling)\n    gfw1 queue 1 (polling)\n"
	if e := verifyPlacement(raw, 2); e != nil {
		t.Fatal(e)
	}
	rotated := strings.NewReplacer("gfw1 queue 0", "gfw1 queue 1", "gfw1 queue 1", "gfw1 queue 0").Replace(raw)
	if verifyQueuePlan(rotated, 2, 2, true) != nil || verifyQueuePlan(raw, 2, 2, true) == nil || verifyQueues(rotated, 2, 2) == nil {
		t.Fatal("WAN rotation not enforced")
	}
	multi := strings.Replace(raw, "Thread 2", "    gfw0 queue 2 (polling)\n    gfw1 queue 2 (polling)\nThread 2", 1) + "    gfw0 queue 3 (polling)\n    gfw1 queue 3 (polling)\n"
	if verifyQueues(multi, 2, 4) != nil || verifyQueues(multi, 2, 2) == nil || verifyQueues(strings.Replace(multi, "queue 2", "queue 3", 1), 2, 4) == nil {
		t.Fatal("RX fanout")
	}
	for _, bad := range []string{"", strings.Replace(raw, "Thread 1", "Thread 3", 1), strings.Replace(raw, "host-fast1", "host-fast0", 1), strings.Replace(raw, "wk_1", "wk_0", 1), strings.Replace(raw, "gfw1", "gfw0", 1), strings.Replace(raw, "polling", "interrupt", 1), strings.Replace(raw, "gfw1", "other", 1)} {
		if verifyPlacement(bad, 2) == nil {
			t.Fatal(bad)
		}
	}
}

func TestLivePins(t *testing.T) {
	threads := "0 vpp_main 66 other (0) 1\n1 vpp_wk_0 workers 69 other (0) 2\n2 vpp_wk_1 workers 70 other (0) 3"
	swapped := func(path string) ([]byte, error) {
		cpu := map[string]string{"/proc/66/status": "1", "/proc/69/status": "3", "/proc/70/status": "2"}[path]
		return []byte("Cpus_allowed_list: " + cpu), nil
	}
	if verifyPins(threads, 1, []int{3, 2}, swapped) == nil {
		t.Fatal("swapped RX workers")
	}
	for _, mask := range []string{"3", "2", "0", "2-3", "", "1,3"} {
		read := func(path string) ([]byte, error) {
			cpu := map[string]string{"/proc/66/status": "1", "/proc/69/status": "2", "/proc/70/status": mask}[path]
			return []byte("Name: vpp\nCpus_allowed_list:\t" + cpu + "\n"), nil
		}
		if err := verifyPins(threads, 1, []int{3, 2}, read); (err == nil) != (mask == "3") {
			t.Fatalf("mask %s: %v", mask, err)
		}
		if verifyPins(threads+"\n"+threads, 1, []int{2, 3}, read) == nil {
			t.Fatal("duplicate worker")
		}
	}
}

func TestReturnGuardWithTranslation(t *testing.T) {
	table := func(expr string) []byte {
		return []byte(`{"nftables":[{"table":{"name":"gfw","family":"inet"}},{"rule":{"expr":[{"counter":{}},` + expr + `]}}]}`)
	}
	if !routedOnly(table(`{"accept":null}`)) || routedOnly(nil) || routedOnly([]byte("{}")) {
		t.Fatal("invalid table check")
	}
	for _, op := range []string{"snat", "dnat", "masquerade", "redirect"} {
		if routedOnly(table(`{"` + op + `":null}`)) {
			t.Fatal(op)
		}
	}
}

func TestAFPacketRX(t *testing.T) {
	raw := "Thread 1 (vpp_wk_0):\n node af-packet-input:\n host-lanf queue 0 (interrupt)\n host-wanp queue 0 (interrupt)\nThread 2 (vpp_wk_1):\n host-lanp queue 0 (interrupt)\n host-wanf queue 0 (interrupt)\n"
	check := func(s string) error { return verifyRX(s, 2, 2, false, true, false) }
	poll := strings.ReplaceAll(raw, "interrupt", "polling")
	if verifyRX(poll, 2, 2, false, true, true) != nil || verifyRX(raw, 2, 2, false, true, true) == nil || check(poll) == nil {
		t.Fatal("idle mode needs a poll on every wake")
	}
	if err := check(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{raw + "host-lanp queue 0 (interrupt)\n", strings.Replace(raw, "wanf", "wanp", 1), strings.Replace(raw, "interrupt", "polling", 1), strings.Replace(raw, "queue 0", "queue 1", 1), strings.Replace(raw, "Thread 2", "Thread 3", 1)} {
		if check(bad) == nil {
			t.Fatal(bad)
		}
	}
	if !validEdge("", "driver: virtio_net\nversion: 1") || !validEdge("macvlan", "driver: macvlan\n") || validEdge("veth", "driver: veth\n") || validEdge("", "driver: ixgbe\n") {
		t.Fatal("edge detection")
	}
}

func TestStrictHookLanes(t *testing.T) {
	raw := `{"nftables":[{"chain":{"name":"packet_audit","type":"filter","hook":"forward","prio":-5,"policy":"drop"}},{"rule":{"chain":"packet_audit","expr":[{"counter":{}},{"queue":{"num":{"symhash":{"mod":4,"offset":43150}}}}]}}]}`
	if !strictHookCount([]byte(raw), 4) {
		t.Fatal(raw)
	}
	for _, n := range []int{0, 1, 2, 3, 5} {
		if strictHookCount([]byte(raw), n) {
			t.Fatal(n)
		}
	}
	for _, bad := range []string{strings.Replace(raw, "43150", "43151", 1), strings.Replace(raw, "symhash", "jhash", 1), strings.Replace(raw, `"num":`, `"flags":["bypass"],"num":`, 1), strings.Replace(raw, "drop", "accept", 1)} {
		if strictHookCount([]byte(bad), 4) {
			t.Fatal(bad)
		}
	}
}

func TestStrictDoubleQueues(t *testing.T) {
	raw := []byte(`{"nftables":[{"chain":{"name":"packet_audit","type":"filter","hook":"forward","prio":-5,"policy":"drop"}},{"rule":{"chain":"packet_audit","expr":[{"counter":{}},{"queue":{"num":{"symhash":{"mod":8,"offset":43150}}}}]}}]}`)
	t.Setenv("GFW_AUDIT_CPUS", "4,5,6,7")
	t.Setenv("GFW_AUDIT_QUEUES_PER_CPU", "1")
	if strictHook(raw) {
		t.Fatal("accepted queues without listeners")
	}
	t.Setenv("GFW_AUDIT_QUEUES_PER_CPU", "2")
	if !strictHook(raw) {
		t.Fatal("rejected matching queue topology")
	}
}

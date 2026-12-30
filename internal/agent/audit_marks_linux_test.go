package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
)

// Run as PID 1 in an offline container. All mutations stay in a fresh netns.
func TestTicketSpaceLinux(t *testing.T) {
	if os.Getenv("GFW_TICKET_LAB") != "isolated" || os.Getpid() != 1 {
		t.Skip("requires isolated test container")
	}
	ip := func(args ...string) string {
		b, e := exec.Command("ip", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%v: %s %v", args, b, e)
		}
		return string(b)
	}
	if strings.TrimSpace(ip("route")) != "" {
		t.Fatal("expected network none")
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	n := NFT{Path: path}
	run := func(code string) {
		if _, err := n.run(code+"\n", "-f", "-"); err != nil {
			t.Fatal(err)
		}
	}
	run(fmt.Sprintf("table inet gfw { comment %q; chain forward { type filter hook forward priority 0; policy accept; }; }", policy.Owner))
	if err = n.checkTicketSpace(); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"-4", "-6"} {
		ip(family, "rule", "add", "pref", "205", "fwmark", "0x1/0xff", "lookup", "main")
		if err = n.checkTicketSpace(); err == nil || !strings.Contains(err.Error(), "fwmark") {
			t.Fatal(family, err)
		}
		ip(family, "rule", "del", "pref", "205")
	}
	run("table inet external { chain checkmarks { type filter hook forward priority -3; policy accept; }; }")
	if err = n.checkTicketSpace(); err == nil || !strings.Contains(err.Error(), "external") {
		t.Fatal(err)
	}
	run("delete table inet external")
	if err = n.checkTicketSpace(); err != nil {
		t.Fatal(err)
	}
}

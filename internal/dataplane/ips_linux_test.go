package dataplane

import (
	"os"
	"testing"
)

// Run inside the lab's Linux firewall namespace after starting Suricata.
func TestLiveIPSReadiness(t *testing.T) {
	if os.Getenv("GFW_LAB_IPS_CHECK") != "1" {
		t.Skip("requires live nftables and IPS listeners in the lab")
	}
	if err := checkIPSReady(t.Context()); err != nil {
		t.Fatal(err)
	}
}

package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/ipsec"
	"github.com/rkislov/gfw/internal/netdiag"
	"github.com/rkislov/gfw/internal/openvpn"
	"github.com/rkislov/gfw/internal/wireguard"
)

func TestVPNReportOnlySummaries(t *testing.T) {
	now := time.Now().UTC()
	wg := WireGuardState{Enabled: true, Runtime: []wireguard.TunnelStatus{{Name: "wg0", Up: true, Peers: []wireguard.PeerStatus{
		{Name: "private-name", PublicKey: "private-key-field", Endpoint: "private-endpoint", LastHandshake: now.Add(-time.Minute).Format(time.RFC3339), RXBytes: 45},
		{LastHandshake: now.Add(-5 * time.Minute).Format(time.RFC3339), TXBytes: 3},
	}}}}
	ov := OpenVPNState{Enabled: true, Active: openvpn.RuntimeConfig{Instances: []openvpn.Instance{{ID: "a", Name: "private-instance", Enabled: true}, {ID: "b"}}}, Runtime: []openvpn.Status{{ID: "a", Running: true, Ready: true, Sessions: []openvpn.Session{{Username: "private-username", RXBytes: 13}}}}}
	ip := IPsecState{Enabled: true, Active: ipsec.Config{Tunnels: []ipsec.Tunnel{{ID: "c", Name: "private-tunnel", Enabled: true}}}, Runtime: []ipsec.Status{{ID: "c", Loaded: true, Established: true, Details: "private-details", Sessions: []ipsec.PeerSession{{Username: "private-client"}}}}}
	out := netdiag.Result{Time: now, Request: netdiag.Request{Tool: "report"}}
	summarizeVPN(&out, wg, ov, ip)
	if len(out.VPN) != 3 || out.VPN[0].Sessions != 1 || out.VPN[0].Peers != 2 || out.VPN[0].RX != 45 || out.VPN[0].TX != 3 || out.VPN[1].RX != 13 || out.VPN[2].State != "established" {
		t.Fatal(out)
	}
	raw, err := json.Marshal(out)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("sensitive fields in report")
	}
}

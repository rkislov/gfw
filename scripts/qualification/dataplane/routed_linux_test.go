package bench

import (
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Shared container networks can have a read-only /proc/sys. Configure
// forwarding on the two private router links only, via RTM_SETLINK.
func routedForward(index int) error {
	const ipv4DevconfForwarding = 1 // linux/ip.h IPV4_DEVCONF_FORWARDING
	req := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	spec := nl.NewRtAttr(unix.IFLA_AF_SPEC, nil)
	inet := spec.AddRtAttr(unix.AF_INET, nil)
	conf := inet.AddRtAttr(unix.IFLA_INET_CONF, nil)
	conf.AddRtAttr(ipv4DevconfForwarding, nl.Uint32Attr(1))
	req.AddData(spec)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// TestRoutedWG only addresses ephemeral kernel peers in the disconnected
// qualification container. The keys never leave this process or the kernel.
func TestRoutedWG(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_DIRECT_LAB") != "1" || os.Getenv("GFW_LAB_LCP") != "1" {
		t.Skip("isolated LCP qualification only")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	must(err)
	defer orig.Close()
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Fatal(err)
		}
		runtime.UnlockOSThread()
	}()
	client, err := netns.GetFromName("lan")
	must(err)
	defer client.Close()
	router, err := netns.GetFromName("vpn")
	must(err)
	defer router.Close()
	if orig.Equal(client) || orig.Equal(router) || client.Equal(router) {
		t.Fatal("requires separate WireGuard namespaces")
	}
	verify := os.Getenv("GFW_LAB_WG_VERIFY") == "1"
	var keys [2]wgtypes.Key
	if !verify {
		for i := range keys {
			keys[i], err = wgtypes.GeneratePrivateKey()
			must(err)
		}
	}
	for i, ns := range []netns.NsHandle{client, router} {
		must(netns.Set(ns))
		ifaces, err := net.Interfaces()
		must(err)
		if len(ifaces) != 3+i {
			t.Fatal("unexpected interfaces")
		}
		wg, err := wgctrl.New()
		must(err)
		defer wg.Close()
		device, err := wg.Device("wgtest")
		must(err)
		if device.Type != wgtypes.LinuxKernel {
			t.Fatal("expected Linux WireGuard")
		}
		if i == 1 && !verify {
			for _, name := range []string{"eth0", "wgtest"} {
				link, err := net.InterfaceByName(name)
				must(err)
				must(routedForward(link.Index))
			}
		}
		if verify {
			if len(device.Peers) != 1 {
				t.Fatal("expected exactly one peer")
			}
			p := device.Peers[0]
			if p.LastHandshakeTime.IsZero() || p.ReceiveBytes == 0 || p.TransmitBytes == 0 {
				t.Fatal("incomplete WireGuard exchange")
			}
			t.Logf("WireGuard peer %d handshake OK rx=%d tx=%d", i, p.ReceiveBytes, p.TransmitBytes)
			continue
		}
		if len(device.Peers) != 0 || device.PublicKey != (wgtypes.Key{}) {
			t.Fatal("refusing existing WireGuard device")
		}
		_, network, err := net.ParseCIDR([]string{"10.2.0.0/24", "10.50.0.2/32"}[i])
		must(err)
		peer := wgtypes.PeerConfig{PublicKey: keys[1-i].PublicKey(), AllowedIPs: []net.IPNet{*network}}
		if i == 0 {
			peer.Endpoint = &net.UDPAddr{IP: net.IPv4(198, 18, 11, 1), Port: 51820}
		}
		port := 51820
		must(wg.ConfigureDevice("wgtest", wgtypes.Config{PrivateKey: &keys[i], ListenPort: &port, Peers: []wgtypes.PeerConfig{peer}}))
	}
}

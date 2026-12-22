//go:build linux

package wireguard

import (
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"os"
	"testing"
)

func TestKernelStagedOwnershipAndForeignProtection(t *testing.T) {
	if os.Getenv("GFW_WG_KERNEL_TEST") != "1" {
		t.Skip("isolated privileged network namespace required")
	}
	c, v := testConfig(t)
	tun := c.Tunnels[0]
	tun.Name = "wgstage"
	c.Tunnels[0] = tun
	l := &Linux{Vault: v, LAN: "lan0"}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = tun.Name
	attrs.Group = ownerGroup(tun)
	link := &netlink.Wireguard{LinkAttrs: attrs}
	if e := netlink.LinkAdd(link); e != nil {
		t.Fatal(e)
	}
	defer netlink.LinkDel(link)
	if e := l.Activate(Empty(), c); e != nil {
		t.Fatal("unaliased but atomically tagged interface not recovered", e)
	}
	if _, e := netlink.LinkByName(tun.Name); e == nil {
		t.Fatal("partial interface remained")
	}
	attrs.Group = 0
	foreign := &netlink.Wireguard{LinkAttrs: attrs}
	if e := netlink.LinkAdd(foreign); e != nil {
		t.Fatal(e)
	}
	defer netlink.LinkDel(foreign)
	if e := l.Activate(Empty(), c); e == nil {
		t.Fatal("foreign interface adopted")
	}
	if _, e := netlink.LinkByName(tun.Name); e != nil {
		t.Fatal("foreign interface lost", e)
	}
}

func TestKernelRoamingKeepaliveUpgrade(t *testing.T) {
	if os.Getenv("GFW_WG_KERNEL_TEST") != "1" {
		t.Skip("isolated privileged network namespace required")
	}
	c, v := testConfig(t)
	tun := c.Tunnels[0]
	p := tun.Peers[0]
	l := &Linux{Vault: v, LAN: "lan0"}
	if err := l.Activate(c, Empty()); err != nil {
		t.Fatal(err)
	}
	defer l.Activate(Empty(), c)
	link, err := netlink.LinkByName(tun.Name)
	if err != nil {
		t.Fatal(err)
	}
	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	device := func() wgtypes.Peer {
		d, err := client.Device(tun.Name)
		if err != nil || len(d.Peers) != 1 {
			t.Fatal("missing peer", err)
		}
		return d.Peers[0]
	}
	if device().PersistentKeepaliveInterval != 0 {
		t.Fatal("new roaming client has gateway keepalive")
	}
	set := func(interval time.Duration) {
		err := client.ConfigureDevice(tun.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: device().PublicKey, UpdateOnly: true, PersistentKeepaliveInterval: &interval,
		}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	set(17 * time.Second)
	if l.verify(c, map[string][]wgtypes.PeerConfig{}) == nil {
		t.Fatal("unexpected interval accepted")
	}
	set(25 * time.Second)
	if l.Verify(c) == nil {
		t.Fatal("legacy configuration not detected")
	}
	// Establish a real session over loopback. Only the client knows an endpoint.
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "wgclient"
	cl := &netlink.Wireguard{LinkAttrs: attrs}
	if err = netlink.LinkAdd(cl); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(cl)
	key, err := v.Key(p.KeyRef, "client")
	if err != nil {
		t.Fatal(err)
	}
	psk, err := v.Key(p.PSKRef, "psk")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := wgtypes.ParseKey(tun.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	interval := 25 * time.Second
	if err = client.ConfigureDevice(attrs.Name, wgtypes.Config{PrivateKey: &key, Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, PresharedKey: &psk, Endpoint: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tun.ListenPort}, PersistentKeepaliveInterval: &interval,
	}}}); err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(cl); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(6 * time.Second)
	for device().LastHandshakeTime.IsZero() && time.Now().Before(until) {
		time.Sleep(50 * time.Millisecond)
	}
	before := device()
	if before.LastHandshakeTime.IsZero() || before.Endpoint == nil {
		t.Fatal("loopback handshake failed")
	}
	if err = l.Activate(c, c); err != nil {
		t.Fatal(err)
	}
	after := device()
	now, err := netlink.LinkByName(tun.Name)
	if err != nil || now.Attrs().Index != link.Attrs().Index || after.PersistentKeepaliveInterval != 0 || !before.LastHandshakeTime.Equal(after.LastHandshakeTime) || after.Endpoint == nil || after.Endpoint.String() != before.Endpoint.String() {
		t.Fatal("session changed during upgrade", err)
	}
	if err = l.Verify(c); err != nil {
		t.Fatal(err)
	}
}

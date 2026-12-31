package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Cache only the verified queue assignment, local to one monitor. A
// generation change (or missing generation support) forces a fresh dump.
// Never cache listener state.
type ipsReadiness struct {
	generation uint32
	layout     ipsLayout
}

func nftGeneration() (uint32, bool) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(200*time.Millisecond)) != nil {
		return 0, false
	}
	const nft = unix.NFNL_SUBSYS_NFTABLES << 8
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: nft | unix.NFT_MSG_GETGEN, Flags: netlink.Request}, Data: make([]byte, 4)})
	if err != nil || len(msgs) != 1 || msgs[0].Header.Type != nft|unix.NFT_MSG_NEWGEN || len(msgs[0].Data) < 4 {
		return 0, false
	}
	attr, err := netlink.NewAttributeDecoder(msgs[0].Data[4:])
	if err != nil {
		return 0, false
	}
	attr.ByteOrder = binary.BigEndian
	for attr.Next() {
		if attr.Type() == unix.NFTA_GEN_ID {
			gen := attr.Uint32()
			return gen, attr.Err() == nil
		}
	}
	return 0, false
}

func checkIPSReady(parent context.Context) error {
	var ips ipsReadiness
	return ips.check(parent)
}

// Check listeners in the Linux firewall namespace, not inside gfw-fast.
// This snapshot checks readiness, not the fate of individual packets.
func (ips *ipsReadiness) check(parent context.Context) error {
	gen, ok := nftGeneration()
	layout := ips.layout
	if !ok || gen != ips.generation || layout.profiles == nil {
		*ips = ipsReadiness{}
		var err error
		layout, err = readIPSLayout(parent)
		if err != nil {
			return err
		}
		if ok {
			end, valid := nftGeneration()
			if valid && end != gen {
				return fmt.Errorf("правила nftables изменились во время проверки IPS")
			}
			if valid {
				*ips = ipsReadiness{generation: gen, layout: layout}
			}
		}
	}
	queues, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		return fmt.Errorf("не удалось проверить очереди IPS: %w", err)
	}
	return layout.ready(string(queues))
}

func readIPSLayout(parent context.Context) (ipsLayout, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "chain", "inet", "gfw_ips", "inspect").Output()
	if err != nil {
		return ipsLayout{}, fmt.Errorf("не удалось прочитать цепочку IPS: %w", err)
	}
	layout, err := parseIPSLayout(raw)
	if err != nil {
		return ipsLayout{}, err
	}
	if layout.monitored {
		forward, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-s", "-nn", "list", "chain", "inet", "gfw", "forward").Output()
		if err != nil {
			return ipsLayout{}, fmt.Errorf("не удалось прочитать метки IPS: %w", err)
		}
		if err = layout.bind(string(forward)); err != nil {
			return ipsLayout{}, err
		}
	}
	return layout, nil
}

package dataplane

import (
	"fmt"
	"net/netip"

	"github.com/rkislov/gfw/internal/feed"
)

// Subtract exceptions rather than adding an early permit that would
// bypass the rest of the firewall. Fail before starting on oversized ACLs.
func denyFeed(f *feed.Filter) ([]string, error) {
	if f == nil {
		return nil, nil
	}
	var acl []string
	var holes []netip.Prefix
	for _, s := range f.Exceptions {
		p := netip.MustParsePrefix(s)
		if p.Addr().Is4() {
			holes = append(holes, p)
		}
	}
	var visit func(netip.Prefix) error
	visit = func(p netip.Prefix) error {
		for _, ex := range holes {
			if !ex.Overlaps(p) {
				continue
			}
			if ex.Bits() <= p.Bits() {
				return nil
			}
			b := p.Addr().As4()
			n := p.Bits()
			if e := visit(netip.PrefixFrom(p.Addr(), n+1)); e != nil {
				return e
			}
			b[n/8] |= 128 >> uint(n%8)
			return visit(netip.PrefixFrom(netip.AddrFrom4(b), n+1))
		}
		if len(acl) >= 160 {
			return fmt.Errorf("слишком большой Security Feed для VPP, используйте XDP на шлюзе Linux")
		}
		acl = append(acl, "deny src "+p.String()+" dst "+any4, "deny src "+any4+" dst "+p.String())
		return nil
	}
	for _, s := range f.Values {
		p := netip.MustParsePrefix(s)
		if p.Addr().Is4() {
			if e := visit(p); e != nil {
				return nil, e
			}
		}
	}
	return acl, nil
}

// A passive DPDK PMD reads a dedicated SPAN veth. No physical NIC is
// probed and the existing GFW NFQUEUE processes retain their configuration.
func (a Inventory) SensorYAML(main, management, worker int) (string, error) {
	if management == worker || worker == main || management == main {
		return "", fmt.Errorf("выберите разные CPU для VPP и сенсора")
	}
	for _, cpu := range []int{main, management, worker} {
		if e := a.CheckCPU(cpu); e != nil {
			return "", e
		}
	}
	return fmt.Sprintf(`%%YAML 1.1
---
dpdk:
  eal-params:
    proc-type: primary
    no-huge:
    no-pci:
    file-prefix: gfw-sensor
    vdev: net_af_packet0,iface=fastids
  interfaces:
    - interface: net_af_packet0
      threads: 1
      multicast: false
      checksum-checks-offload: false
      rx-descriptors: 1024
      tx-descriptors: 1024
      mempool-size: 8191
      mempool-cache-size: 128
      copy-mode: none
      copy-iface: none
threading:
  set-cpu-affinity: yes
  cpu-affinity:
    - management-cpu-set:
        cpu: [ %d ]
        mode: exclusive
    - worker-cpu-set:
        cpu: [ %d ]
        mode: exclusive
`, management, worker), nil
}

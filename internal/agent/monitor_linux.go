package agent

import "github.com/safchain/ethtool"

// Only subtract a confirmed overlap. Some drivers report XDP_DROP outside
// rx_dropped; on those drivers subtracting it could mask real packet loss.
func driverXDP(name string, rx uint64) *uint64 {
	e, err := ethtool.NewEthtool()
	if err != nil {
		return nil
	}
	defer e.Close()
	driver, err := e.DriverName(name)
	if err != nil || driver != "virtio_net" {
		return nil
	}
	stats, err := e.Stats(name)
	if err != nil {
		return nil
	}
	return virtioOverlap(stats, rx)
}

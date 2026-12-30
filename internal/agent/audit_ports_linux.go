package agent

import (
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/safchain/ethtool"
)

// Observe system interface counters separately. They include local traffic,
// drops before FORWARD and potentially aggregated packets. Never subtract
// these values from the ledger or change offload settings while polling.
func auditPorts(names map[string]bool) []AuditPort {
	links, err := net.Interfaces()
	if err != nil {
		return nil
	}
	tool, toolErr := ethtool.NewEthtool()
	if toolErr == nil {
		defer tool.Close()
	}
	var result []AuditPort
	for _, link := range links {
		if !names[link.Name] || link.Flags&net.FlagLoopback != 0 {
			continue
		}
		p := AuditPort{Name: link.Name, Counters: map[string]uint64{}}
		for _, k := range []string{"rx_packets", "tx_packets", "rx_dropped", "tx_dropped"} {
			raw, err := os.ReadFile("/sys/class/net/" + link.Name + "/statistics/" + k)
			if err == nil {
				if n, e := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); e == nil {
					p.Counters[k] = n
				}
			}
		}
		if toolErr == nil {
			if f, e := tool.Features(link.Name); e == nil {
				if v, ok := f["generic-receive-offload"]; ok {
					p.GRO = &v
				}
				if v, ok := f["generic-segmentation-offload"]; ok {
					p.GSO = &v
				}
			}
		}
		result = append(result, p)
	}
	return result
}

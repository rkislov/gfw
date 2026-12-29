package dataplane

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/metrics"
)

const sampleFile = Dir + "/counters.json"

func Counters() *metrics.Transit {
	b, e := os.ReadFile(sampleFile)
	if e != nil {
		return nil
	}
	var t metrics.Transit
	if json.Unmarshal(b, &t) != nil || t.At > time.Now().UnixMilli() || time.Since(time.UnixMilli(t.At)) > 6*time.Second {
		return nil
	}
	return &t
}

// show interface groups nonzero counters under each interface header.
// Missing headers or an admin-down port invalidate the entire sample.
func parsePorts(raw string, names [2]string) ([2]metrics.TransitPort, error) {
	var ports [2]metrics.TransitPort
	var p *metrics.TransitPort
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if len(f) >= 3 && (f[2] == "up" || f[2] == "down") {
			p = nil
			for i, n := range names {
				if n == f[0] && f[2] == "up" {
					p = &ports[i]
					p.Name = n
				}
			}
		}
		if p == nil {
			continue
		}
		n, e := strconv.ParseUint(f[len(f)-1], 10, 64)
		if e != nil {
			continue
		}
		what := f[len(f)-2]
		if len(f) >= 3 && (what == "packets" || what == "bytes") {
			what = f[len(f)-3] + " " + what
		}
		switch what {
		case "rx packets":
			p.RX = n
		case "tx packets":
			p.TX = n
		case "rx bytes":
			p.RXBytes = n
		case "tx bytes":
			p.TXBytes = n
		case "rx-error":
			p.RXErrors = n
		case "tx-error":
			p.TXErrors = n
		case "drops":
			p.Drops = n
		}
	}
	for i, p := range ports {
		if p.Name == "" {
			return ports, fmt.Errorf("порт VPP %s не поднят", names[i])
		}
	}
	return ports, nil
}
func snapshot(line string, p Plan, c Config, start int64, confirmed bool) error {
	ports, e := parsePorts(line, p.Ports)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(metrics.Transit{Engine: c.Engine, Started: start, At: time.Now().UnixMilli(), Confirmed: confirmed, HA: c.HA, Mirror: c.Mirror, Ports: ports})
	if e != nil {
		return e
	}
	if e = os.WriteFile(sampleFile+".tmp", raw, 0600); e != nil {
		return e
	}
	return os.Rename(sampleFile+".tmp", sampleFile)
}

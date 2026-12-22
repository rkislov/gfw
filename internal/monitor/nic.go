package monitor

import "fmt"

// NIC holds one native counter sample. DriverXDP is present only for a
// driver known to include XDP drops in the aggregate RX drop counter.
type NIC struct {
	Index     int     `json:"ifindex"`
	RX        uint64  `json:"rx_drops,string"`
	TX        uint64  `json:"tx_drops,string"`
	Program   uint32  `json:"program_id,omitempty"`
	Manual    uint64  `json:"manual_drops,string"`
	Feed      uint64  `json:"feed_drops,string"`
	DriverXDP *uint64 `json:"driver_xdp_drops,string,omitempty"`
}

type NICDelta struct {
	RX       uint64 `json:"rx_loss,string"`
	TX       uint64 `json:"tx_loss,string"`
	Manual   uint64 `json:"manual,string"`
	Feed     uint64 `json:"feed,string"`
	Excluded uint64 `json:"excluded,string"`
	XDPValid bool   `json:"xdp_valid"`
}

func Interface(name string, n NIC) Check {
	c := Probe("nic-"+name, "Интерфейс "+name, true, true, "Первый замер")
	c.NIC = &n
	return c
}

// Never subtract lifetime totals. A driver counter can survive replacement
// of the BPF program. TX drops must never be offset by RX policy decisions.
func (c *Check) observeNIC(old *NIC) {
	n := c.NIC
	if old == nil || n.Index != old.Index || n.Index <= 0 {
		c.State = "unknown"
		c.Detail = "Ожидание следующего замера"
		return
	}
	d := &NICDelta{}
	c.Delta = d
	if n.RX >= old.RX {
		d.RX = n.RX - old.RX
	}
	if n.TX >= old.TX {
		d.TX = n.TX - old.TX
	}
	if n.Program != 0 && n.Program == old.Program && n.Manual >= old.Manual && n.Feed >= old.Feed {
		d.XDPValid = true
		d.Manual = n.Manual - old.Manual
		d.Feed = n.Feed - old.Feed
		if n.DriverXDP != nil && old.DriverXDP != nil && *n.DriverXDP >= *old.DriverXDP {
			budget := min(d.RX, *n.DriverXDP-*old.DriverXDP)
			d.Excluded = min(budget, d.Manual)
			d.Excluded += min(budget-d.Excluded, d.Feed)
			d.RX -= d.Excluded
		}
	}
	c.Detail = fmt.Sprintf("Потери за интервал · RX %d · TX %d", d.RX, d.TX)
	if d.RX > 0 || d.TX > 0 {
		c.State = "error"
	} else if n.RX < old.RX || n.TX < old.TX {
		c.State = "unknown"
		c.Detail = "Сброс счётчика · ожидается следующий замер"
	}
}

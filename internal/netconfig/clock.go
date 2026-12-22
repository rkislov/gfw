package netconfig

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"
)

// ClockStatus is a live chrony reading, independent of the network draft.
type ClockStatus struct {
	State     string  `json:"state"`
	Managed   bool    `json:"managed"`
	Source    string  `json:"source,omitempty"`
	Stratum   int     `json:"stratum,omitempty"`
	OffsetMS  float64 `json:"offset_ms"`
	Reference int64   `json:"reference,omitempty"`
}

func ReadClock(parent context.Context) ClockStatus {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	managed := unitActive(ctx, "gfw-net-ntp.service")
	raw, err := tool(ctx, "chronyc", "-n", "-c", "tracking")
	if err != nil {
		return ClockStatus{State: "unavailable", Managed: managed}
	}
	status := parseTracking(string(raw))
	status.Managed = managed
	return status
}

// chronyc -c reports reference time as Unix seconds and system offset in seconds.
func parseTracking(line string) ClockStatus {
	unknown := ClockStatus{State: "unavailable"}
	fields := strings.Split(strings.TrimSpace(line), ",")
	if len(fields) != 14 {
		return unknown
	}
	stratum, e1 := strconv.Atoi(fields[2])
	ref, e2 := strconv.ParseFloat(fields[3], 64)
	offset, e3 := strconv.ParseFloat(fields[4], 64)
	if e1 != nil || e2 != nil || e3 != nil || stratum < 0 || stratum > 16 || math.IsNaN(ref) || ref < 0 || ref > 253402300799 || math.IsNaN(offset) || math.IsInf(offset*1000, 0) {
		return unknown
	}
	if stratum == 0 || stratum == 16 || ref == 0 || fields[0] == "00000000" || fields[13] == "Not synchronised" {
		return ClockStatus{State: "unsynced"}
	}
	switch fields[13] {
	case "Normal", "Insert second", "Delete second":
	default:
		return unknown
	}
	source := fields[1]
	if source == "" {
		source = fields[0]
	}
	if fields[0] == "7F7F0101" && (fields[1] == "" || fields[1] == "127.127.1.1") {
		return ClockStatus{State: "local"}
	}
	return ClockStatus{State: "synced", Source: source, Stratum: stratum, Reference: int64(ref), OffsetMS: offset * 1000}
}

package netconfig

import (
	"context"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ClockStatus is a live chrony reading, independent of the network draft.
type ClockSource struct {
	Name      string  `json:"name"`
	Address   string  `json:"address"`
	Selection string  `json:"selection"`
	Stratum   int     `json:"stratum"`
	Reach     string  `json:"reach"`
	OffsetMS  float64 `json:"offset_ms"`
}
type ClockStatus struct {
	Sources   []ClockSource `json:"sources,omitempty"`
	Selected  string        `json:"selected,omitempty"`
	System    bool          `json:"system"`
	State     string        `json:"state"`
	Managed   bool          `json:"managed"`
	Source    string        `json:"source,omitempty"`
	Stratum   int           `json:"stratum,omitempty"`
	OffsetMS  float64       `json:"offset_ms"`
	Reference int64         `json:"reference,omitempty"`
}

func ReadClock(parent context.Context) ClockStatus {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	system := clockUnit() != ""
	managed := system && hasClockProfile() || unitActive(ctx, "gfw-net-ntp.service")
	raw, err := tool(ctx, "chronyc", "-n", "-c", "tracking")
	if err != nil {
		return ClockStatus{State: "unavailable", Managed: managed, System: system}
	}
	status := parseTracking(string(raw))
	status.Managed = managed
	status.System = system
	rows, err := tool(ctx, "chronyc", "-nc", "sources")
	if err != nil {
		return status
	}
	status.Sources = parseSources(string(rows))
	args := []string{"-nc", "-m"}
	for _, source := range status.Sources {
		args = append(args, "sourcename "+source.Address)
	}
	if len(status.Sources) > 0 {
		names, e := tool(ctx, "chronyc", args...)
		if e == nil {
			status.setNames(string(names))
		}
	}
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

// Resolve original chrony names by numeric address. A second query in display
// order could label the wrong server if sources changed between samples.
func parseSources(raw string) []ClockSource {
	var sources []ClockSource
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Split(line, ",")
		if len(f) != 10 || (f[0] != "^" && f[0] != "=") {
			continue
		}
		addr, err := netip.ParseAddr(f[2])
		stratum, e1 := strconv.Atoi(f[3])
		offset, e2 := strconv.ParseFloat(f[7], 64)
		if err != nil || addr.Zone() != "" || e1 != nil || e2 != nil || math.IsNaN(offset) || math.IsInf(offset*1000, 0) {
			continue
		}
		sources = append(sources, ClockSource{Name: addr.String(), Address: addr.String(), Selection: f[1], Stratum: stratum, Reach: f[5], OffsetMS: offset * 1000})
		if len(sources) >= 64 {
			break
		}
	}
	return sources
}
func (s *ClockStatus) setNames(raw string) {
	names := strings.Split(strings.TrimSpace(raw), "\n")
	if len(names) != len(s.Sources) {
		return
	}
	for i, name := range names {
		row := &s.Sources[i]
		if validServer(name) {
			row.Name = name
		}
		if row.Selection == "*" && s.State == "synced" && s.Source == row.Address {
			s.Selected = row.Name
		}
	}
}
func (s ClockStatus) Matches(n *Clock) bool {
	if n == nil || s.State != "synced" || s.Selected == "" || !s.Managed {
		return false
	}
	for _, server := range n.Servers {
		if strings.EqualFold(s.Selected, server) || server == s.Source {
			return true
		}
	}
	return false
}

package shadowips

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Coverage counts syntactically representable, standalone rule lines.
// No subset is exported. A successful inventory never authorizes switching
// engines or implies equivalent state tracking or detection.
type Coverage struct {
	Active       int            `json:"active_lines"`
	UDP          int            `json:"literal_udp"`
	TCP          int            `json:"stream_tcp"`
	Unsupported  int            `json:"unsupported"`
	DuplicateIDs int            `json:"duplicate_supported_ids"`
	Limit        int            `json:"image_limit"`
	Fits         bool           `json:"entire_input_compilable"`
	ByProtocol   map[string]int `json:"header_protocol"`
}

func Inventory(src io.Reader) (Coverage, error) {
	if src == nil {
		return Coverage{}, errors.New("no rule input")
	}
	report := Coverage{Limit: maxRules, ByProtocol: make(map[string]int)}
	seen := make(map[uint32]bool)
	scanner := bufio.NewScanner(src)
	for scanner.Scan() {
		text := strings.Trim(scanner.Text(), " \t")
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		report.Active++
		key := "other"
		// Report only fixed protocol groups. Avoid echoing arbitrary rule bytes.
		fields := strings.Fields(text)
		if len(fields) > 1 {
			switch fields[1] {
			case "tcp", "udp", "ip", "icmp", "icmpv6", "http", "http2", "dns", "tls", "smtp", "ftp", "ssh", "smb", "quic", "dcerpc", "dhcp":
				key = fields[1]
			}
		}
		report.ByProtocol[key]++
		rule, err := parseRule(text)
		if err != nil {
			report.Unsupported++
			continue
		}
		if rule.tcp {
			report.TCP++
		} else {
			report.UDP++
		}
		if seen[rule.sid] {
			report.DuplicateIDs++
		}
		seen[rule.sid] = true
	}
	if err := scanner.Err(); err != nil {
		return Coverage{}, fmt.Errorf("read rule inventory: %w", err)
	}
	report.Fits = report.Active > 0 && report.Active <= report.Limit && report.Unsupported == 0 && report.DuplicateIDs == 0
	return report, nil
}

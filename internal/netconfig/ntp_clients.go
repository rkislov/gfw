package netconfig

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Chrony exposes counters per client. These are independent of NFLOG packet
// decisions and must not be interpreted as confirmations of individual replies.
type NTPClient struct {
	Address  string `json:"address"`
	Requests uint64 `json:"requests"`
	Dropped  uint64 `json:"dropped"`
	Last     int64  `json:"last"`
}
type NTPClients struct {
	Clients   []NTPClient `json:"clients"`
	Truncated bool        `json:"truncated"`
}

func ReadNTPClients(parent context.Context) (NTPClients, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	raw, err := tool(ctx, "chronyc", "-nc", "clients")
	if err != nil {
		return NTPClients{}, err
	}
	return parseNTPClients(string(raw), time.Now().Unix())
}

func parseNTPClients(raw string, now int64) (NTPClients, error) {
	out := NTPClients{Clients: []NTPClient{}}
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		// Address, NTP hits, drops, poll, rate-limited poll, age, then
		// command-channel statistics (not NTP client requests).
		col := strings.Split(strings.TrimSpace(line), ",")
		if len(col) < 6 {
			return NTPClients{}, errors.New("invalid chronyc clients row")
		}
		ip, ipErr := netip.ParseAddr(col[0])
		requests, reqErr := strconv.ParseUint(col[1], 10, 64)
		drops, dropErr := strconv.ParseUint(col[2], 10, 64)
		age, ageErr := strconv.ParseUint(col[5], 10, 32)
		if ipErr != nil || reqErr != nil || dropErr != nil || ageErr != nil {
			return NTPClients{}, errors.New("invalid chronyc clients fields")
		}
		if requests == 0 {
			continue
		}
		client := NTPClient{Address: ip.Unmap().String(), Requests: requests, Dropped: drops}
		if now > 0 && age < uint64(now) && age != 1<<32-1 {
			client.Last = now - int64(age)
		}
		out.Clients = append(out.Clients, client)
	}
	slices.SortStableFunc(out.Clients, func(a, b NTPClient) int { return cmp.Compare(b.Last, a.Last) })
	// Bound the response sent over the agent socket independently of the size
	// of the daemon's client table. Keep the most recent entries.
	const limit = 10000
	if len(out.Clients) > limit {
		out.Truncated = true
		out.Clients = out.Clients[:limit]
	}
	return out, nil
}

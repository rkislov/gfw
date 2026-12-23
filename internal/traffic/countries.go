package traffic

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
)

// SourceCountries adds display metadata to a search result only. A missing
// dictionary must not prevent the operator from reading the traffic log.
func (c *ClickHouse) SourceCountries(ctx context.Context, events []Event, slot string) {
	ips := []string{}
	seen := map[string]bool{}
	for _, event := range events {
		ip, err := netip.ParseAddr(event.Source)
		if err != nil || !ip.Unmap().IsGlobalUnicast() || ip.Unmap().IsPrivate() || ip.Zone() != "" || seen[event.Source] {
			continue
		}
		seen[event.Source] = true
		ips = append(ips, event.Source)
	}
	if len(ips) == 0 {
		return
	}
	q := "SELECT src," + countryExpression("src", slot) + " AS country FROM (SELECT arrayJoin(splitByChar(',',{ips:String})) AS src) FORMAT JSON"
	b, err := c.request(ctx, q, nil, url.Values{"param_ips": {strings.Join(ips, ",")}, "max_execution_time": {"1"}})
	var result struct {
		Data []struct{ Src, Country string }
	}
	if err != nil || json.Unmarshal(b, &result) != nil {
		return
	}
	countries := map[string]string{}
	for _, r := range result.Data {
		if len(r.Country) == 2 && r.Country != "ZZ" && r.Country != "XX" {
			countries[r.Src] = r.Country
		}
	}
	for i := range events {
		events[i].SourceCountry = countries[events[i].Source]
	}
}

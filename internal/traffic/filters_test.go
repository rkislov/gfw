package traffic

import (
	"net/url"
	"strings"
	"testing"
)

func TestSearchFilters(t *testing.T) {
	params := url.Values{}
	input := url.Values{"rule": {"office", "dmz"}, "filter": {"src:eq:2001:db8::/32", "port:ne:443"}, "match": {"any"}, "q": {"TCP"}}
	where, err := searchFilters(input, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(where) != 3 || !strings.Contains(where[0], " OR ") || !strings.Contains(where[1], " OR NOT ") || !strings.Contains(where[2], "{quick:UInt8}") {
		t.Fatalf("unexpected query %v", where)
	}
	if params.Get("param_f0") != "2001:db8::/32" || params.Get("param_f1") != "443" || params.Get("param_quick") != "6" || params.Get("param_rule1") != "dmz" {
		t.Fatal(params)
	}
	for _, raw := range []string{"unknown:eq:abc", "src:eq:wrong", "port:eq:65536", "device:custom:abc"} {
		if _, err := searchFilters(url.Values{"filter": {raw}}, url.Values{}); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestNATFilters(t *testing.T) {
	// Missing NFLOG addresses must neither break the search nor exclude
	// unrelated events from a negated IP filter.
	ip, err := searchCondition("ip", "ne", "10.2.0.4", "ip", url.Values{})
	if err != nil || !strings.HasPrefix(ip, "NOT ") || strings.Count(ip, "ifNull(isIPAddressInRange(nullIf(") != 4 {
		t.Fatalf("unexpected address filter %q, %v", ip, err)
	}
	for _, test := range []struct {
		input url.Values
		want  string
	}{
		{url.Values{"q": {"Masquerade"}}, "direction = 'nat' AND action = 'masquerade'"},
		{url.Values{"q": {"NaT"}}, "nat = 1"},
		{url.Values{"q": {"SNAT"}}, "src != reply_dst OR sport != reply_dport"},
		{url.Values{"nat": {"dnat"}}, "dst != reply_src OR dport != reply_sport"},
		{url.Values{"filter": {"nat:ne:nat"}}, "NOT (nat = 1 OR direction = 'nat')"},
		{url.Values{"filter": {"nat:eq:snat", "nat:eq:dnat"}}, ") AND (nat = 1"},
	} {
		params := url.Values{}
		where, err := searchFilters(test.input, params)
		if err != nil || len(where) != 1 || !strings.Contains(where[0], test.want) || len(params) != 0 {
			t.Errorf("%v returned %v, %v, %v", test.input, where, params, err)
		}
	}
	for _, raw := range []string{"nat:eq:other", "nat:has:nat", "nat:lacks:snat", "nat:eq:nat OR 1"} {
		if _, err := searchFilters(url.Values{"filter": {raw}}, url.Values{}); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestEventIDFilter(t *testing.T) {
	id := strings.Repeat("3", 32) + "-p-12345"
	for _, input := range []url.Values{{"event_id": {id}}, {"filter": {"event_id:eq:" + id}}, {"q": {id}}} {
		clauses, err := searchFilters(input, url.Values{})
		if err != nil || len(clauses) != 1 || !strings.Contains(clauses[0], "event_id") || strings.Contains(clauses[0], id) {
			t.Fatal(clauses, err)
		}
	}
}

func TestPacketFilter(t *testing.T) {
	id := strings.Repeat("d", 32) + "-p-125"
	p := url.Values{}
	parts, err := searchFilters(url.Values{"filter": {"packet_id:eq:" + id}}, p)
	if err != nil || len(parts) != 1 || strings.Contains(parts[0], id) || p.Get("param_f0") != id {
		t.Fatal(parts, p, err)
	}
	for _, filter := range []string{"packet_id:eq:xx", "packet_id:has:" + id, "packet_id:eq:" + id + " OR 1", "packet_id:eq:" + id[:35] + "0"} {
		if _, err = searchFilters(url.Values{"filter": {filter}}, p); err == nil {
			t.Fatal(filter)
		}
	}
}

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

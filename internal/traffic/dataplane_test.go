package traffic

import (
	"os"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/metrics"
)

func TestTransitStore(t *testing.T) {
	if os.Getenv("GFW_FAST_CLICKHOUSE") != "isolated" {
		t.Skip("requires a disposable ClickHouse")
	}
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"})
	now := time.Now().UnixMilli()
	v := metrics.Transit{Engine: "af-xdp", Started: now - 1000, At: now, Ports: [2]metrics.TransitPort{{Name: "gfw0", RX: 19}, {Name: "gfw1", TX: 17}}}
	if e := c.Transit(t.Context(), v); e != nil {
		t.Fatal(e)
	}
	b, e := c.request(t.Context(), "SELECT sum(rx),sum(tx) FROM gfw_dataplane_v1 WHERE engine='af-xdp' AND at_ms=(SELECT max(at_ms) FROM gfw_dataplane_v1)", nil, nil)
	if e != nil || string(b) != "19\t17\n" {
		t.Fatal(string(b), e)
	}
}

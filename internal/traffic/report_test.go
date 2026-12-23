package traffic

import (
	"context"
	"net/url"
	"os"
	"testing"
)

func TestReportParameters(t *testing.T) {
	c := Connect(Destination{})
	for _, q := range []string{"mode=flows&field=rule", "mode=blocks&field=bogus", "mode=flows&field=src&sort=x"} {
		args, _ := url.ParseQuery(q + "&minutes=60&limit=10&sort=events")
		if _, err := c.Report(context.Background(), args); err == nil || err.Error() != "Проверьте параметры отчёта" {
			t.Fatal(q, err)
		}
	}
}

func TestReportIsolatedClickHouse(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_REPORT_TEST") != "1" {
		t.Skip("requires disposable ClickHouse")
	}
	ctx := context.Background()
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	for _, sql := range []string{ddl,
		"CREATE TABLE regions (network String,country String) ENGINE=Memory",
		"INSERT INTO regions VALUES ('192.0.2.0/24','US'),('2001:db8::/32','DE')",
		"CREATE DICTIONARY gfw_geoip (network String,country String) PRIMARY KEY network SOURCE(CLICKHOUSE(DB 'default' TABLE 'regions')) LAYOUT(IP_TRIE()) LIFETIME(300)",
		"INSERT INTO gfw_traffic_v1 (at_ms,event_id,kind,src,dst,proto,dport,bytes,reply_bytes,action,rule) SELECT toUnixTimestamp64Milli(now64(3)),toString(number),arrayElement(['new','update','destroy','rule','rule','destroy'],number+1),'192.0.2.2','2001:db8::1',6,443,if(number=5,NULL,128),32,if(number=3,'drop','accept'),'web' FROM numbers(6)",
	} {
		if err := c.execute(ctx, sql, nil); err != nil {
			t.Fatal(sql, err)
		}
	}
	events := []Event{{Source: "192.0.2.3"}, {Source: "2001:db8::1"}, {Source: "10.0.0.1"}, {Source: "192.0.2.3"}}
	c.SourceCountries(ctx, events, "")
	if events[0].SourceCountry != "US" || events[1].SourceCountry != "DE" || events[2].SourceCountry != "" || events[3].SourceCountry != "US" {
		t.Fatal(events)
	}
	args := url.Values{"mode": {"flows"}, "sort": {"volume"}, "limit": {"10"}, "minutes": {"15"}}
	for _, field := range []string{"src", "dst", "app", "port", "src_country", "dst_country", "rule", "in", "out"} {
		args.Set("field", field)
		if field == "rule" {
			args.Set("mode", "blocks")
		}
		v, err := c.Report(ctx, args)
		if err != nil || len(v.Data) != 1 {
			t.Fatal(field, v, err)
		}
		t.Log(field, v)
		args.Set("trend", "1")
		args.Set("label", v.Data[0].Label)
		series, e := c.Report(ctx, args)
		if e != nil || series.Totals.Events != v.Totals.Events || len(series.Data) == 0 {
			t.Fatal(field, series, e)
		}
		args.Del("trend")
		if args.Get("mode") == "blocks" {
			if v.Totals.Events != 1 || v.Totals.Volume != 128 {
				t.Fatal(v)
			}
		} else if v.Totals.Events != 2 || v.Totals.Volume != 192 || v.Totals.Missing != 1 {
			t.Fatal(v)
		}
		if field == "src_country" && v.Data[0].Label != "US" || field == "dst_country" && v.Data[0].Label != "DE" || field == "app" && v.Data[0].Label != "HTTPS" {
			t.Fatal(v)
		}
	}
	// Multiple time buckets plus WITH TOTALS exercise the production trend query.
	if err := c.execute(ctx, "INSERT INTO gfw_traffic_v1 (at_ms,event_id,kind,src,action,bytes) SELECT toUnixTimestamp64Milli(now64(3))-toInt64(number)*300000,concat('trend-',toString(number)),'rule','192.0.2.2','drop',1 FROM numbers(10)", nil); err != nil {
		t.Fatal(err)
	}
	args.Set("field", "src_country")
	args.Set("trend", "1")
	args.Set("minutes", "60")
	args.Set("label", "US")
	v, err := c.Report(ctx, args)
	if err != nil || len(v.Data) < 10 || v.Totals.Events != 11 {
		t.Fatal(v, err)
	}
	for i, row := range v.Data {
		if row.Label == "" || i > 0 && row.Label <= v.Data[i-1].Label {
			t.Fatal("invalid bucket order", v)
		}
	}

}

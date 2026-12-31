package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

type ReportRow struct {
	Label   string `json:"label"`
	Events  uint64 `json:"events,string"`
	Volume  uint64 `json:"volume,string"`
	Missing uint64 `json:"missing,string"`
}

type Report struct {
	Until  int64       `json:"until_ms,omitempty"`
	Data   []ReportRow `json:"data"`
	Totals ReportRow   `json:"totals"`
}

// Only use fixed SQL expressions. Count a connection once when it closes,
// not on each conntrack update. NFLOG has per-packet bytes, not flow bytes.
func (c *ClickHouse) Report(ctx context.Context, args url.Values) (Report, error) {
	return c.ReportGeo(ctx, args, "")
}
func (c *ClickHouse) ReportGeo(ctx context.Context, args url.Values, slot string) (Report, error) {
	var out Report
	field := args.Get("field")
	expr := map[string]string{
		"in":  "if(in_ifindex=0,'—',concat('if#',toString(in_ifindex)))",
		"out": "if(out_ifindex=0,'—',concat('if#',toString(out_ifindex)))",
		"src": "src", "dst": "dst", "rule": "concat(toString(revision),' · ',rule)",
		"port": "if(proto IN (6,17),concat(if(proto=6,'TCP','UDP'),'/',toString(dport)),concat('IP/',toString(proto)))",
		"app":  `multiIf(proto NOT IN (6,17),'Другой IP',dport=53,'DNS',proto=17 AND dport=443,'QUIC / HTTPS',proto=17 AND dport=123,'NTP',proto=17 AND dport IN (67,68),'DHCP',proto=17 AND dport IN (500,4500),'IPsec',proto=17 AND dport=51820,'WireGuard',dport=1194,'OpenVPN',proto=6,transform(dport,[22,25,80,110,143,443,465,587,853,993,995,3389,8080,8443],['SSH','SMTP','HTTP','POP3','IMAP','HTTPS','SMTP','SMTP','DNS over TLS','IMAPS','POP3S','RDP','HTTP','HTTPS'],'Другой TCP'),'Другой UDP')`,
	}[field]
	geo := field == "src_country" || field == "dst_country"
	if geo {
		col := "src"
		if field == "dst_country" {
			col = "dst"
		}
		expr = countryExpression(col, slot)
	}
	minutes, err := strconv.Atoi(args.Get("minutes"))
	limit, e := strconv.Atoi(args.Get("limit"))
	mode, order := args.Get("mode"), args.Get("sort")
	if mode == "l7" {
		decision := "if(kind='vpp'," + trafficFields["l7_action"][0] + ",toString(action))"
		switch field {
		case "client_app":
			expr = "concat(src,' · '," + trafficFields["application"][0] + ")"
		case "user_app":
			expr = "concat(if(empty(splitByChar('|',flow_id)[6]),'Без авторизации',splitByChar('|',flow_id)[6]),' · '," + trafficFields["application"][0] + ")"
		case "decision":
			expr = "concat(toString(revision),' · ',rule,' · '," + trafficFields["group"][0] + ",' · '," + decision + ")"
		case "application", "category", "group", "master":
			expr = trafficFields[field][0]
		case "verdict":
			expr = decision
		case "app":
			expr = ""
		}
		if order != "events" {
			return out, errors.New("Для L7 доступен подсчёт решений")
		}
	}
	if expr == "" || err != nil || minutes != 15 && minutes != 60 && minutes != 1440 && minutes != 10080 || e != nil || limit != 10 && limit != 25 && limit != 50 || mode != "l7" && mode != "blocks" && mode != "flows" || (field == "rule" || field == "in" || field == "out") && mode == "flows" || order != "events" && order != "volume" {
		return out, errors.New("Проверьте параметры отчёта")
	}
	filter := "kind='destroy'"
	volume := "ifNull(bytes,0)+ifNull(reply_bytes,0)"
	missing := "isNull(bytes) OR isNull(reply_bytes)"
	if mode == "l7" {
		filter = "(kind='l7' OR (kind='vpp' AND notEmpty(" + trafficFields["l7_action"][0] + ")))"
		volume = "toUInt64(0)"
		missing = "toUInt8(0)"
	}
	if mode == "blocks" {
		filter = "kind='rule' AND action IN ('drop','reject')"
		volume = "ifNull(bytes,0)"
		missing = "isNull(bytes)"
	}
	params := url.Values{"max_execution_time": {"7"}, "max_threads": {"2"}, "max_memory_usage": {"268435456"}}
	sorting := "toUInt64(" + order + ") DESC,label"
	if args.Get("trend") == "1" {
		if !args.Has("label") || len(args.Get("label")) > 512 {
			return out, errors.New("Выберите строку отчёта")
		}
		params.Set("param_series", args.Get("label"))
		filter += " AND (" + expr + ")={series:String}"
		step := map[int]int{15: 60000, 60: 300000, 1440: 3600000, 10080: 21600000}[minutes]
		expr = fmt.Sprintf("toString(intDiv(at_ms,%d)*%d)", step, step)
		// WITH TOTALS can evaluate ORDER BY for the empty aggregate key.
		sorting = "toInt64OrZero(label) ASC"
		limit = 128
	}
	out.Until = time.Now().UnixMilli()
	params.Set("param_until", strconv.FormatInt(out.Until, 10))
	sql := fmt.Sprintf(`SELECT %s AS label,toString(count()) AS events,toString(sum(%s)) AS volume,toString(countIf(%s)) AS missing
 FROM %s FINAL WHERE at_ms >= {until:Int64}-%d AND at_ms <= {until:Int64} AND %s
 GROUP BY label WITH TOTALS ORDER BY %s LIMIT %d FORMAT JSON`, expr, volume, missing, table, minutes*60000, filter, sorting, limit)
	b, err := c.request(ctx, sql, nil, params)
	if err != nil {
		if geo {
			return out, fmt.Errorf("GeoIP недоступен. Проверьте установку базы стран и права ClickHouse. %w", err)
		}
		return out, err
	}
	if json.Unmarshal(b, &out) != nil || out.Data == nil {
		return Report{}, errors.New("Неполный ответ ClickHouse")
	}
	return out, nil
}

func countryExpression(col, slot string) string {
	dictionary := "gfw_geoip"
	if slot == "a" || slot == "b" {
		dictionary += "_" + slot
	}
	return fmt.Sprintf(`multiIf(isIPv4String(%[1]s),dictGetOrDefault('%[2]s','country',tuple(toUInt32(toIPv4OrDefault(%[1]s))),'—'),isIPv6String(%[1]s),dictGetOrDefault('%[2]s','country',tuple(IPv6StringToNum(%[1]s)),'—'),'—')`, col, dictionary)
}

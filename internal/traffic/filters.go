package traffic

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Only fixed column names and operators enter the query. All user input is
// passed separately as typed ClickHouse parameters.
var trafficFields = map[string][]string{
	"packet_id": {"event_id"},
	"kernel_us": {"splitByChar('|',flow_id)[8]"},
	"trace":     {"splitByChar('|',flow_id)[7]"},
	"ip":        {"src", "dst", "reply_src", "reply_dst"},
	"src":       {"src"}, "dst": {"dst"},
	"port":  {"sport", "dport", "reply_sport", "reply_dport"},
	"sport": {"sport"}, "dport": {"dport"},
	"proto": {"proto"}, "rule": {"rule"}, "action": {"action"}, "kind": {"kind"},
	"event_id": {"event_id"}, "direction": {"direction"}, "flow_id": {"splitByChar('|',flow_id)[1]"}, "device": {"device"},
	"nat":         {"nat"},
	"user":        {"splitByChar('|',flow_id)[6]"},
	"application": {"splitByChar('|',flow_id)[3]"}, "category": {"splitByChar('|',flow_id)[4]"},
	"group": {"splitByChar('|',flow_id)[5]"}, "master": {"splitByChar('|',flow_id)[2]"},
	"l7_action": {"splitByChar('|',flow_id)[11]"}, "l7_ordinal": {"splitByChar('|',flow_id)[12]"},
}

// Conntrack's reply tuple runs in reverse. Both sides can change in one flow.
var natConditions = map[string]string{
	"nat":        "nat = 1 OR direction = 'nat'",
	"masquerade": "direction = 'nat' AND action = 'masquerade'",
	"snat":       "nat = 1 AND reply_dst != '' AND (src != reply_dst OR sport != reply_dport) OR (direction = 'nat' AND action IN ('snat','masquerade'))",
	"dnat":       "nat = 1 AND reply_src != '' AND (dst != reply_src OR dport != reply_sport) OR (direction = 'nat' AND action = 'dnat')",
}

func searchCondition(field, op, value, key string, params url.Values) (string, error) {
	columns, ok := trafficFields[field]
	value = strings.TrimSpace(value)
	if !ok || value == "" || len(value) > 256 || strings.ContainsAny(value, "\x00\r\n\t") {
		return "", errors.New("Укажите поле и значение фильтра")
	}
	negative := op == "ne" || op == "lacks"
	substring := op == "has" || op == "lacks"
	if !negative && !substring && op != "eq" {
		return "", errors.New("Неизвестный оператор фильтра")
	}
	var parts []string
	param := "{" + key + ":String}"
	switch {
	case field == "packet_id":
		if substring || len(value) < 36 || !runPattern.MatchString(value[:32]) || value[32:35] != "-p-" || value[35] == '0' {
			return "", errors.New("Укажите полный ID транзитного пакета")
		}
		if _, err := strconv.ParseUint(value[35:], 10, 63); err != nil {
			return "", errors.New("Некорректный номер пакета")
		}
		// Limit candidates to a single collector run. Neither a header digest
		// nor a wall clock alone identifies a retransmission. Require a unique
		// packet with the same kernel timestamp. No FINAL in the uniqueness test.
		const signature = "(device,boot,namespace,proto,splitByChar('|',flow_id)[7],splitByChar('|',flow_id)[8])"
		// Striped packet runs end in 00..08. Their NFLOG and VPP rows
		// live under the parent run, sharing its first 120 bits. Include
		// sibling packets in the uniqueness checks, just like CheckLanePath.
		prefix := "33"
		if lane, err := strconv.ParseUint(value[30:32], 16, 8); err == nil && lane <= MaxPacketLanes {
			prefix = "30"
		}
		scope := "at_ms >= {since:Int64} AND startsWith(event_id,substring(" + param + ",1," + prefix + "))"
		// A forwarding decision must also match both endpoints and the
		// conntrack direction. NAT can rewrite the tuple at another hook.
		// VPP lacks a Linux timestamp. Expose a candidate only for a unique
		// header and a matching tuple in this run, never for a shared trace.
		const tuple = "src,dst,sport,dport"
		const tag = "(device,boot,namespace,proto,splitByChar('|',flow_id)[7])"
		packets := " FROM gfw_traffic_v1 WHERE " + scope + " AND kind='packet' AND match(splitByChar('|',flow_id)[7],'^[0-9a-f]{32}$')"
		target := packets + " AND event_id=" + param
		onlyTag := " AND " + tag + " IN (SELECT " + tag + target + ")"
		single := func(sig, extra string) string {
			return "SELECT " + sig + packets + extra + onlyTag + " GROUP BY " + sig + " HAVING count()=1 AND any(event_id)=" + param
		}
		const ticket = "(device,boot,namespace,proto,splitByChar('|',flow_id)[7],splitByChar('|',flow_id)[9])"
		ticketMatch := single(ticket, " AND toUInt64OrZero(splitByChar('|',flow_id)[9]) BETWEEN 2684354560 AND 2952790015")
		stamp := single(signature, " AND toUInt64OrZero(splitByChar('|',flow_id)[8])>0")
		const forwardTuple = tuple + ",direction='reply',zone,splitByChar('|',flow_id)[1]"
		sameHook := "(" + forwardTuple + ") IN (SELECT " + forwardTuple + target + ")"
		byTime := signature + " IN (" + stamp + ")"
		byTicket := ticket + " IN (" + ticketMatch + ")"
		noTicket := "splitByChar('|',flow_id)[9]='' AND " + signature + " IN (" + single(signature, " AND splitByChar('|',flow_id)[9]='' AND toUInt64OrZero(splitByChar('|',flow_id)[8])>0") + ")"
		sameFlow := "(zone,splitByChar('|',flow_id)[1]) IN (SELECT zone,splitByChar('|',flow_id)[1]" + target + ")"
		// At prerouting a resolved DNAT hit has the FORWARD destination
		// in the reply tuple. Never link an unresolved rewrite by time alone.
		natTuple := "(src,if(action='dnat',reply_src,dst),sport,if(action='dnat',reply_sport,dport),zone) IN (SELECT " + tuple + ",zone" + target + " AND direction='original')"
		natMatch := "(kind='rule' AND direction='nat' AND " + byTime + " AND " + natTuple + ")"
		l7Tuple := "(" + tuple + ") IN (SELECT " + tuple + target + ")"
		l7Match := "(kind='l7' AND " + l7Tuple + " AND " + sameFlow + " AND (" + byTicket + " OR (splitByChar('|',flow_id)[9]='' AND " + byTime + ")))"
		forwardMatch := "(kind='rule' AND direction IN ('forward','reply') AND " + sameHook + " AND (" + byTicket + " OR (" + noTicket + ")))"
		linux := "(" + natMatch + " OR " + l7Match + " OR " + forwardMatch + ")"
		// At WAN egress the source can already be translated. A resolved
		// postrouting hit gives the reverse tuple. Require a single mapping
		// for this timestamp, zone and complete original FORWARD tuple.
		before := "(" + tuple + ",zone) IN (SELECT " + tuple + ",zone" + target + " AND direction='original')"
		translated := "SELECT any(reply_dst),any(reply_src),any(reply_dport),any(reply_sport) FROM gfw_traffic_v1 WHERE " + scope +
			" AND kind='rule' AND direction='nat' AND nat AND action IN ('snat','masquerade') AND " + byTime + " AND " + before +
			" GROUP BY " + signature + " HAVING count()=1"
		direct := "(" + tuple + ") IN (SELECT " + tuple + target + ")"
		afterNAT := "(direction='wan' AND (" + tuple + ") IN (" + translated + "))"
		candidate := "(kind='vpp' AND " + tag + " IN (" + single(tag, "") + ") AND (" + direct + " OR " + afterNAT + ") AND " + tag + " IN (SELECT " + tag + " FROM gfw_traffic_v1 WHERE " + scope + " AND kind='vpp'" + onlyTag + " GROUP BY " + tag + " HAVING count()=1))"
		parts = []string{"event_id=" + param, "(" + scope + " AND (" + linux + " OR " + candidate + "))"}
	case field == "nat":
		condition, ok := natConditions[strings.ToLower(value)]
		if !ok || substring {
			return "", errors.New("Выберите NAT, SNAT, DNAT или Masquerade и условие равенства или неравенства")
		}
		parts = []string{condition}
	case substring:
		for _, column := range columns {
			parts = append(parts, "positionCaseInsensitiveUTF8(toString("+column+"),"+param+") > 0")
		}
	case field == "ip" || field == "src" || field == "dst":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			ip, err := netip.ParseAddr(value)
			if err != nil || ip.Zone() != "" {
				return "", errors.New("Укажите IP или CIDR")
			}
			ip = ip.Unmap()
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		value = prefix.Masked().String()
		for _, column := range columns {
			// NFLOG can omit the reply tuple. Empty strings are invalid IPs.
			parts = append(parts, "ifNull(isIPAddressInRange(nullIf("+column+",''),"+param+"),0)")
		}
	case field == "port" || field == "sport" || field == "dport":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return "", errors.New("Укажите порт от 1 до 65535")
		}
		for _, column := range columns {
			parts = append(parts, column+"={"+key+":UInt16}")
		}
	case field == "proto":
		if _, err := strconv.ParseUint(value, 10, 8); err != nil {
			return "", errors.New("Некорректный номер протокола")
		}
		parts = []string{"proto={" + key + ":UInt8}"}
	case field == "kind" && value == "flow":
		parts = []string{"kind != 'rule' AND kind != 'l7' AND kind != 'packet' AND kind != 'vpp'"}
	default:
		parts = []string{columns[0] + "=" + param}
	}
	if field != "nat" {
		params.Set("param_"+key, value)
	}
	clause := "(" + strings.Join(parts, " OR ") + ")"
	if negative {
		clause = "NOT " + clause
	}
	return clause, nil
}

func searchFilters(input, params url.Values) ([]string, error) {
	var conditions, group []string
	if len(input["filter"])+len(input["rule"]) > 32 || len(input["q_rule"]) > 64 {
		return nil, errors.New("Слишком много условий поиска")
	}
	if match := input.Get("match"); match != "" && match != "all" && match != "any" {
		return nil, errors.New("Неизвестный способ объединения условий")
	}
	// Preserve links from the rule editor and existing API clients.
	for _, field := range []string{"kind", "user", "application", "category", "group", "l7_action", "l7_ordinal", "ip", "port", "proto", "action", "event_id", "packet_id", "kernel_us", "flow_id", "trace", "device", "nat"} {
		if value := input.Get(field); value != "" {
			if field == "kind" && value != "vpp" && value != "packet" && value != "l7" && value != "flow" && value != "rule" {
				return nil, errors.New("Неизвестный вид события")
			}
			clause, err := searchCondition(field, "eq", value, field, params)
			if err != nil {
				return nil, err
			}
			conditions = append(conditions, clause)
		}
	}
	var rules []string
	for i, value := range input["rule"] {
		if value == "" {
			continue
		}
		clause, err := searchCondition("rule", "eq", value, "rule"+strconv.Itoa(i), params)
		if err != nil {
			return nil, err
		}
		rules = append(rules, clause)
	}
	if len(rules) > 0 {
		conditions = append(conditions, "("+strings.Join(rules, " OR ")+")")
	}
	for i, raw := range input["filter"] {
		// Split only twice so IPv6 addresses are preserved.
		parts := strings.SplitN(raw, ":", 3)
		if len(parts) != 3 {
			return nil, errors.New("Неполное условие поиска")
		}
		clause, err := searchCondition(parts[0], parts[1], parts[2], "f"+strconv.Itoa(i), params)
		if err != nil {
			return nil, err
		}
		group = append(group, clause)
	}
	if len(group) > 0 {
		join := " AND "
		if input.Get("match") == "any" {
			join = " OR "
		}
		conditions = append(conditions, "("+strings.Join(group, join)+")")
	}
	if q := strings.TrimSpace(input.Get("q")); q != "" {
		var quick []string
		field, op := "ip", "has"
		if _, ok := natConditions[strings.ToLower(q)]; ok {
			field, op = "nat", "eq"
		} else if _, err := netip.ParsePrefix(q); err == nil {
			op = "eq"
		} else if ip, err := netip.ParseAddr(q); err == nil && ip.Zone() == "" {
			op = "eq"
		} else if port, err := strconv.ParseUint(q, 10, 16); err == nil && port != 0 {
			field, op = "port", "eq"
		} else if proto, ok := map[string]string{"TCP": "6", "UDP": "17", "ICMP": "1", "ICMPV6": "58", "ESP": "50", "SCTP": "132"}[strings.ToUpper(q)]; ok {
			field, op, q = "proto", "eq", proto
		}
		clause, err := searchCondition(field, op, q, "quick", params)
		if err != nil {
			return nil, err
		}
		quick = append(quick, clause)
		if op == "has" {
			for _, column := range []string{"rule", "device", "event_id", "flow_id", "action", "direction", "kind"} {
				quick = append(quick, "positionCaseInsensitiveUTF8("+column+",{quick:String}) > 0")
			}
		}
		for i, id := range input["q_rule"] {
			clause, err := searchCondition("rule", "eq", id, "qr"+strconv.Itoa(i), params)
			if err != nil {
				return nil, err
			}
			quick = append(quick, clause)
		}
		conditions = append(conditions, "("+strings.Join(quick, " OR ")+")")
	}
	return conditions, nil
}

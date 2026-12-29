package traffic

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
)

// Fingerprints are observations, never ACK identities. Count neighbouring
// packets too, so a collision across a segment boundary remains ambiguous.
type PathReport struct {
	Packets        uint64 `json:"packets"`
	Rules          uint64 `json:"rules"`
	MissingRule    uint64 `json:"missing_rule"`
	SharedTrace    uint64 `json:"shared_trace"`
	Ambiguous      uint64 `json:"ambiguous"`
	TupleMismatch  uint64 `json:"tuple_mismatch"`
	NoTrace        uint64 `json:"no_trace"`
	WrongDirection uint64 `json:"wrong_direction"`
	L7             uint64 `json:"l7"`
	VPP            uint64 `json:"vpp"`
}

func (c *ClickHouse) CheckPath(ctx context.Context, run string, w AuditWindow) (PathReport, error) {
	var p PathReport
	if !validWindow(run, w) {
		return p, errRow
	}
	params := url.Values{"param_run": {run + "-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)}, "param_start": {strconv.FormatInt(w.MinMS-2000, 10)}, "param_end": {strconv.FormatInt(w.MaxMS+2000, 10)}, "max_threads": {"2"}, "max_execution_time": {"6"}, "max_bytes_to_read": {"536870912"}, "max_memory_usage": {"268435456"}}
	// FORWARD and its rule share the pre-SNAT tuple. Egress may have a
	// different tuple, so attribute VPP and L7 only on a unique fingerprint.
	raw, err := c.request(ctx, `WITH match(tag,'^[0-9a-f]{32}$') AS tagged,
 (tagged AND total_p=1 AND total_l<=1 AND total_v<=1) AS unique_path,
 (total_p=1 AND total_r=1 AND absent=1) AS different_tuple
 SELECT sum(n) AS packets,
 sumIf(paired,tagged) AS rules,
 sumIf(reversed,tagged) AS wrong_direction,
 sumIf(absent,tagged AND different_tuple) AS tuple_mismatch,
 sumIf(absent,tagged AND NOT different_tuple) AS missing_rule,
 sumIf(uncertain,tagged) AS ambiguous,
 sumIf(n,NOT tagged) AS no_trace,
 sumIf(n,tagged AND NOT unique_path) AS shared_trace,
 sumIf(n,unique_path AND total_l=1) AS l7,
 sumIf(n,unique_path AND total_v=1) AS vpp
 FROM (
 SELECT tag,proto,sum(target) AS n,
 sum(np) AS total_p,sum(nr) AS total_r,sum(nl) AS total_l,sum(nv) AS total_v,
 sumIf(target,np=1 AND nr=1 AND pr=rr) AS paired,
 sumIf(target,np=1 AND nr=1 AND pr!=rr) AS reversed,
 sumIf(target,np=1 AND nr=0) AS absent,
 sumIf(target,np>1 OR nr>1) AS uncertain
 FROM (
 SELECT splitByChar('|',flow_id)[7] AS tag,proto,
 countIf(kind='packet' AND startsWith(event_id,concat({run:String},'p-')) AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}) AS target,
 countIf(kind='packet') AS np,countIf(kind='packet' AND direction='reply') AS pr,
 countIf(kind='rule') AS nr,countIf(kind='rule' AND direction='reply') AS rr,
 countIf(kind='l7') AS nl,countIf(kind='vpp') AS nv
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND startsWith(event_id,{run:String}) AND (kind IN ('packet','l7','vpp') OR (kind='rule' AND direction IN ('forward','reply')))
 GROUP BY tag,proto,src,dst,sport,dport
 ) GROUP BY tag,proto HAVING n>0
 ) FORMAT JSONEachRow`, nil, params)
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if p.Packets != p.Rules+p.MissingRule+p.NoTrace+p.TupleMismatch+p.Ambiguous+p.WrongDirection {
		return p, errRow
	}
	return p, nil
}

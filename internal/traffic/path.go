package traffic

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"time"
)

// Fingerprints are observations, never ACK identities. Count neighbouring
// packets too, so a collision across a segment boundary remains ambiguous.
type PathReport struct {
	VPPMarked     uint64 `json:"vpp_marked"`
	VPPOriginal   uint64 `json:"vpp_original"`
	VPPReply      uint64 `json:"vpp_reply"`
	VPPConflicts  uint64 `json:"vpp_conflicts"`
	OriginalPairs uint64 `json:"original_pairs"`
	ReplyPairs    uint64 `json:"reply_pairs"`
	InvalidRules  uint64 `json:"invalid_rules"`

	FlowCandidates uint64 `json:"flow_candidates"`
	FlowConflicts  uint64 `json:"flow_conflicts"`
	StampMismatch  uint64 `json:"stamp_mismatch"`
	TicketPairs    uint64 `json:"ticket_pairs"`
	KernelPairs    uint64 `json:"kernel_pairs"`
	NAT            uint64 `json:"nat"`
	RuleDeficit    uint64 `json:"rule_deficit"`
	RuleSurplus    uint64 `json:"rule_surplus"`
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
	return c.checkPath(ctx, run, w, false)
}

func (c *ClickHouse) CheckLanePath(ctx context.Context, run string, w AuditWindow) (PathReport, error) {
	return c.checkPath(ctx, run, w, true)
}

func (c *ClickHouse) checkPath(ctx context.Context, run string, w AuditWindow, striped bool) (PathReport, error) {
	p, err := c.pathWindow(ctx, run, w, striped)
	if err != nil || (p.MissingRule == 0 && p.RuleDeficit == 0) {
		return p, err
	}
	// Older WALs used dequeue time for packet.At but kernel time for
	// NFLOG. Look only at the target serials for evidence of skew. Never
	// infer a verdict or merge two reports. Re-run all joins and limits
	// once, and only if a kernel timestamp was outside the search window.
	params := url.Values{
		"param_prefix": {run + "-p-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)},
		"param_start": {strconv.FormatInt(w.MinMS, 10)}, "param_end": {strconv.FormatInt(w.MaxMS, 10)},
		"max_threads": {"1"}, "max_execution_time": {"6"}, "max_bytes_to_read": {"536870912"}, "max_memory_usage": {"268435456"},
	}
	raw, err := c.request(ctx, `WITH intDiv(toInt64OrZero(splitByChar('|',flow_id)[8]),1000) AS kernel_ms
 SELECT min(kernel_ms) AS first_ms, max(kernel_ms) AS last_ms
 FROM gfw_traffic_v1 WHERE kind='packet' AND at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND startsWith(event_id,{prefix:String}) AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}
 AND kernel_ms BETWEEN 1 AND 8589934591999 FORMAT JSONEachRow`, nil, params)
	if err != nil {
		return PathReport{}, err
	}
	var bounds struct {
		First *int64 `json:"first_ms"`
		Last  *int64 `json:"last_ms"`
	}
	if json.Unmarshal(raw, &bounds) != nil || bounds.First == nil || bounds.Last == nil ||
		*bounds.First < 0 || *bounds.Last < *bounds.First || *bounds.Last >= (1<<33)*1000 {
		return PathReport{}, errRow
	}
	if *bounds.First == 0 || (*bounds.First >= w.MinMS-2000 && *bounds.Last <= w.MaxMS+2000) {
		return p, nil
	}
	w.MinMS, w.MaxMS = min(w.MinMS, *bounds.First), max(w.MaxMS, *bounds.Last)
	return c.pathWindow(ctx, run, w, striped)
}

func (c *ClickHouse) pathWindow(ctx context.Context, run string, w AuditWindow, striped bool) (PathReport, error) {
	var p PathReport
	if !validWindow(run, w) {
		return p, errRow
	}
	// A full two-segment read can spill several GROUP BY stages to disk.
	// Keep the short write/receipt timeout and transport intact. The caller
	// can still impose a tighter deadline (e.g. the live dashboard).
	client := *c.client
	client.Timeout = 60 * time.Second
	reader := ClickHouse{destination: c.destination, client: &client}
	params := url.Values{"param_run": {run + "-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)}, "param_start": {strconv.FormatInt(w.MinMS-2000, 10)}, "param_end": {strconv.FormatInt(w.MaxMS+2000, 10)},
		// Three nested GROUP BY stages retain observation, tuple and trace
		// keys. Bound blocks and spill before competing with ingest for RAM.
		"max_threads": {"1"}, "max_block_size": {"8192"}, "max_execution_time": {"45"}, "max_bytes_to_read": {"536870912"}, "max_memory_usage": {"268435456"}, "max_bytes_before_external_group_by": {"50331648"}}
	params.Set("param_group", run+"-")
	if striped {
		params.Set("param_group", run[:30])
		// A lane shares the time range with up to eight readers. Allow
		// a bounded scan of their neighbouring rows without increasing
		// the memory, spill, timeout or concurrency limits.
		params.Set("max_bytes_to_read", strconv.FormatInt(int64(MaxPacketLanes)<<29, 10))
	}
	// FORWARD and its rule share the pre-SNAT tuple. Egress may have a
	// different tuple, so attribute VPP and L7 only on a unique fingerprint.
	parts := 1 + int((w.Last-w.First)/16384)
	if striped {
		// A quiet queue can span millions of neighbouring observations.
		// Partition on the actual input cardinality, not its own serials.
		raw, err := reader.request(ctx, `SELECT count() AS observations FROM gfw_traffic_v1
 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64} AND startsWith(event_id,{group:String})
 AND (kind IN ('packet','l7','vpp') OR (kind='rule' AND direction IN ('forward','reply','nat')))
 FORMAT JSONEachRow`, nil, params)
		if err != nil {
			return p, err
		}
		var size struct {
			Observations *uint64 `json:"observations"`
		}
		if json.Unmarshal(raw, &size) != nil || size.Observations == nil || *size.Observations > 256*98304 {
			return p, errRow
		}
		parts = max(parts, 1+int(*size.Observations/98304))
	}
	raw, err := reader.pathParts(ctx, `WITH match(tag,'^[0-9a-f]{32}$') AS tagged,
 (tagged AND total_p=1 AND total_l<=1 AND total_v<=1) AS unique_path,
 (total_p=1 AND total_r=1 AND absent=1) AS different_tuple
 SELECT sum(n) AS packets,
 sumIf(paired,tagged) AS rules,
 sumIf(stamped,tagged) AS kernel_pairs,
 sumIf(stamped-replies,tagged) AS original_pairs,
 sumIf(replies,tagged) AS reply_pairs,
 sumIf(invalid,tagged) AS invalid_rules,
 sumIf(tickets,tagged) AS ticket_pairs,
 sumIf(changed,tagged) AS stamp_mismatch,
 sumIf(candidates,tagged) AS flow_candidates,
 sumIf(conflicts,tagged) AS flow_conflicts,
 sumIf(n,unique_path AND total_nat>0) AS nat,
 sumIf(deficit,tagged) AS rule_deficit,
 sumIf(surplus,tagged) AS rule_surplus,
 sumIf(reversed,tagged) AS wrong_direction,
 sumIf(absent,tagged AND different_tuple) AS tuple_mismatch,
 sumIf(absent,tagged AND NOT different_tuple) AS missing_rule,
 sumIf(uncertain,tagged) AS ambiguous,
 sumIf(n,NOT tagged) AS no_trace,
 sumIf(n,tagged AND NOT unique_path) AS shared_trace,
 sumIf(n,unique_path AND total_l=1) AS l7,
 sumIf(n,unique_path AND total_v=1) AS vpp, sum(marked) AS vpp_marked
 FROM (
 SELECT device,boot,namespace,tag,proto,sum(target) AS n,
 sum(tagged_vpp) AS marked,sum(nn) AS total_nat,sum(np) AS total_p,sum(nr) AS total_r,sum(nl) AS total_l,sum(nv) AS total_v,
 sumIf(target,np=1 AND nr=1 AND pr=rr AND pf=rf AND NOT conflict) + sumIf(same_stamp,np>1 OR nr>1) AS paired,
 sum(same_stamp) AS stamped,sum(same_reply) AS replies,sum(bad) AS invalid, sum(same_ticket) AS tickets,
 sumIf(target,np=1 AND nr=1 AND pr=rr AND conflict) AS changed,
 sumIf(target,np=1 AND nr=1 AND pr=rr AND conflict AND tupleElement(pf,2)!='' AND pf=rf) AS candidates,
 sumIf(target,np=1 AND nr=1 AND pr=rr AND pf!=rf) + sumIf(flow_errors,np>1 OR nr>1) AS conflicts,
 sumIf(if(np>nr,np-nr,0),target>0 AND target=np) AS deficit,
 sumIf(if(nr>np,nr-np,0),target>0 AND target=np) AS surplus,
 sumIf(target,np=1 AND nr=1 AND pr!=rr) AS reversed,
 sumIf(target,np=1 AND nr=0) AS absent,
 sumIf(target-same_stamp,np>1 OR nr>1 OR (np=1 AND nr=1 AND pr=rr AND (conflict OR pf!=rf))) AS uncertain
 FROM (
 SELECT device,boot,namespace,tag,proto,sum(is_target) AS target,sum(packets_at) AS np,sum(rules_at) AS nr,
 max(pflow) AS pf,max(rflow) AS rf,sum(packet_reply) AS pr,sum(rule_reply) AS rr,sum(l7_at) AS nl,sum(marked_at) AS tagged_vpp,sum(vpp_at) AS nv,sum(nat_at) AS nn,
 sumIf(is_target,stamp>0 AND packets_at=1 AND rules_at=1 AND packet_reply=rule_reply AND pflow=rflow) AS same_stamp,
 sumIf(is_target,stamp>0 AND packets_at=1 AND rules_at=1 AND packet_reply=1 AND rule_reply=1 AND pflow=rflow) AS same_reply,
 sumIf(is_target,bad_rules>0) AS bad,
 sumIf(is_target,stamp>=9223372036854775808 AND packets_at=1 AND rules_at=1 AND packet_reply=rule_reply AND pflow=rflow) AS same_ticket,
 sumIf(is_target,stamp>0 AND packets_at=1 AND rules_at=1 AND pflow!=rflow) AS flow_errors,
 ((max(stamp)>=9223372036854775808 OR (maxIf(stamp,packets_at>0)>0 AND maxIf(stamp,rules_at>0)>0)) AND maxIf(stamp,packets_at>0)!=maxIf(stamp,rules_at>0)) AS conflict
 FROM (
 SELECT device,boot,namespace,splitByChar('|',flow_id)[7] AS tag,proto,src,dst,sport,dport,if(toUInt64OrZero(splitByChar('|',flow_id)[9]) BETWEEN 2684354560 AND 2952790015, toUInt64OrZero(splitByChar('|',flow_id)[9])+9223372036854775808, toUInt64OrZero(splitByChar('|',flow_id)[8])) AS stamp,
 countIf(kind='packet' AND startsWith(event_id,concat({run:String},'p-')) AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}) AS is_target,
 maxIf(tuple(zone,splitByChar('|',flow_id)[1]),kind='packet') AS pflow,
 maxIf(tuple(zone,splitByChar('|',flow_id)[1]),kind='rule' AND direction!='nat') AS rflow,
 countIf(kind='rule' AND direction!='nat' AND (empty(rule) OR action NOT IN ('accept','drop','reject'))) AS bad_rules,
 countIf(kind='packet') AS packets_at,countIf(kind='packet' AND direction='reply') AS packet_reply,
 countIf(kind='rule' AND direction!='nat') AS rules_at,countIf(kind='rule' AND direction='reply') AS rule_reply,countIf(kind='rule' AND direction='nat') AS nat_at,
 countIf(kind='vpp' AND stamp>=9223372036854775808) AS marked_at,countIf(kind='l7') AS l7_at,countIf(kind='vpp') AS vpp_at
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND cityHash64(splitByChar('|',flow_id)[7]) % {parts:UInt64} = {part:UInt64}
 AND startsWith(event_id,{group:String}) AND (kind IN ('packet','l7','vpp') OR (kind='rule' AND direction IN ('forward','reply','nat')))
 GROUP BY device,boot,namespace,tag,proto,src,dst,sport,dport,stamp
 ) GROUP BY device,boot,namespace,tag,proto,src,dst,sport,dport
 ) GROUP BY device,boot,namespace,tag,proto HAVING n>0 OR marked>0
 ) FORMAT JSONEachRow`, params, parts)
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if p.Packets != p.Rules+p.MissingRule+p.NoTrace+p.TupleMismatch+p.Ambiguous+p.WrongDirection {
		return p, errRow
	}
	if p.VPPMarked != 0 {
		// A ticket survives NAT. Require exactly one Linux packet, its
		// accepting rule and one VPP observation. Only compare within the
		// same run and namespace. Reuse or segmentation is not proof.
		raw, err = reader.pathParts(ctx, `SELECT
    sumIf(v,ok AND replies=0) AS vpp_original,
    sumIf(v,ok AND replies=1) AS vpp_reply,
    sumIf(v,NOT ok) AS vpp_conflicts
    FROM (
     SELECT device,boot,namespace,toUInt64OrZero(splitByChar('|',flow_id)[9]) AS ticket,
      countIf(kind='packet') AS np,
      countIf(kind='packet' AND startsWith(event_id,concat({run:String},'p-')) AND toUInt64OrZero(substring(event_id,36)) BETWEEN {low:UInt64} AND {high:UInt64}) AS target,
      countIf(kind='packet' AND direction='reply') AS replies,
      countIf(kind='rule') AS nr,countIf(kind='rule' AND direction='reply') AS reverse_rules,
      countIf(kind='rule' AND action='accept' AND notEmpty(rule)) AS accepted,
      countIf(kind='vpp') AS v,
      countIf(kind='vpp' AND direction IN ('wan','lan') AND action IN ('egress','drop')) AS valid_vpp,
      uniqExactIf(tuple(src,dst,sport,dport,zone,splitByChar('|',flow_id)[1]),kind IN ('packet','rule')) AS linux_flows,
      uniqExact(tuple(proto,splitByChar('|',flow_id)[7])) AS traces,
      min(length(splitByChar('|',flow_id)[7])) AS width,
      (np=1 AND nr=1 AND accepted=1 AND v=1 AND valid_vpp=1 AND linux_flows=1 AND replies=reverse_rules AND traces=1 AND width=32) AS ok
     FROM gfw_traffic_v1
     WHERE at_ms BETWEEN {start:Int64} AND {end:Int64} AND startsWith(event_id,{group:String})
      AND (kind IN ('vpp','packet') OR (kind='rule' AND direction IN ('forward','reply')))
      AND ticket BETWEEN 2684354560 AND 2952790015
      AND ticket % {parts:UInt64} = {part:UInt64}
     GROUP BY device,boot,namespace,ticket HAVING target>0 AND v>0
    ) FORMAT JSONEachRow`, params, parts)
		if err != nil {
			return p, err
		}
		var result struct {
			Original  *uint64 `json:"vpp_original"`
			Reply     *uint64 `json:"vpp_reply"`
			Conflicts *uint64 `json:"vpp_conflicts"`
		}
		if json.Unmarshal(raw, &result) != nil || result.Original == nil || result.Reply == nil || result.Conflicts == nil {
			return p, errRow
		}
		p.VPPOriginal, p.VPPReply, p.VPPConflicts = *result.Original, *result.Reply, *result.Conflicts
		p.VPPMarked = p.VPPOriginal + p.VPPReply + p.VPPConflicts
	}
	return p, nil
}

// Partition by the outer GROUP BY key, never by event time or packet
// sequence. Repeated headers, neighbouring segments and translated tuples
// must stay together. The VPP join uses the ticket instead, so even a
// mismatched trace is compared. A failed partition invalidates the report.
func (c *ClickHouse) pathParts(ctx context.Context, query string, params url.Values, parts int) ([]byte, error) {
	params.Set("param_parts", strconv.Itoa(parts))
	var totals map[string]uint64
	for i := 0; i < parts; i++ {
		params.Set("param_part", strconv.Itoa(i))
		raw, err := c.request(ctx, query, nil, params)
		if err != nil || parts == 1 {
			return raw, err
		}
		var values map[string]uint64
		if json.Unmarshal(raw, &values) != nil || len(values) == 0 {
			return nil, errRow
		}
		if i == 0 {
			totals = values
			continue
		}
		if len(totals) != len(values) {
			return nil, errRow
		}
		for key, n := range values {
			v, ok := totals[key]
			if !ok || v+n < v {
				return nil, errRow
			}
			totals[key] = v + n
		}
	}
	return json.Marshal(totals)
}

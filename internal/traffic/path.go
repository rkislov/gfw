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
	var p PathReport
	if !validWindow(run, w) {
		return p, errRow
	}
	params := url.Values{"param_run": {run + "-"}, "param_low": {strconv.FormatUint(w.First, 10)}, "param_high": {strconv.FormatUint(w.Last, 10)}, "param_start": {strconv.FormatInt(w.MinMS-2000, 10)}, "param_end": {strconv.FormatInt(w.MaxMS+2000, 10)},
		// Three nested GROUP BY stages retain observation, tuple and trace
		// keys. Bound blocks and spill before competing with ingest for RAM.
		"max_threads": {"1"}, "max_block_size": {"8192"}, "max_execution_time": {"10"}, "max_bytes_to_read": {"536870912"}, "max_memory_usage": {"268435456"}, "max_bytes_before_external_group_by": {"50331648"}}
	// FORWARD and its rule share the pre-SNAT tuple. Egress may have a
	// different tuple, so attribute VPP and L7 only on a unique fingerprint.
	raw, err := c.request(ctx, `WITH match(tag,'^[0-9a-f]{32}$') AS tagged,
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
 sumIf(n,unique_path AND total_v=1) AS vpp
 FROM (
 SELECT device,boot,namespace,tag,proto,sum(target) AS n,
 sum(nn) AS total_nat,sum(np) AS total_p,sum(nr) AS total_r,sum(nl) AS total_l,sum(nv) AS total_v,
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
 max(pflow) AS pf,max(rflow) AS rf,sum(packet_reply) AS pr,sum(rule_reply) AS rr,sum(l7_at) AS nl,sum(vpp_at) AS nv,sum(nat_at) AS nn,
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
 countIf(kind='l7') AS l7_at,countIf(kind='vpp') AS vpp_at
 FROM gfw_traffic_v1 WHERE at_ms BETWEEN {start:Int64} AND {end:Int64}
 AND startsWith(event_id,{run:String}) AND (kind IN ('packet','l7','vpp') OR (kind='rule' AND direction IN ('forward','reply','nat')))
 GROUP BY device,boot,namespace,tag,proto,src,dst,sport,dport,stamp
 ) GROUP BY device,boot,namespace,tag,proto,src,dst,sport,dport
 ) GROUP BY device,boot,namespace,tag,proto HAVING n>0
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

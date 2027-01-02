#!/bin/bash
# Only for fresh, disconnected lab databases. The physical data has one
# independent row per packet. Do not apply this view on an installed GFW.
gfw_packets_ddl() {
  local encoding=
  case ${1:-packets} in
    packets) ;;
    packets-delta) encoding=' CODEC(Delta(8), LZ4)' ;;
    *) return 2 ;;
  esac
  cat <<SQL
CREATE TABLE gfw_vpp_packets_v1 (
  boot FixedString(32), seq UInt64$encoding, at_ms Int64,
  flow_id String CODEC(ZSTD(1)), src String, dst String,
  sport UInt16, dport UInt16, proto UInt8, bytes UInt16, rule String,
  revision Int64, action UInt8, direction UInt8, out_ifindex UInt32,
  CONSTRAINT valid_packet CHECK seq>0 AND action<=1 AND direction<=1
) ENGINE=ReplacingMergeTree
PARTITION BY toYYYYMM(toDateTime(intDiv(at_ms,1000)))
ORDER BY (at_ms,boot,seq)
TTL toDateTime(intDiv(at_ms,1000)) + toIntervalDay(30)
SETTINGS non_replicated_deduplication_window=1024
SQL
}

gfw_packets_view() {
  # Only invariants of gw_encode may be expanded here. The generic
  # conntrack/NAT schema must never be written through this encoder.
  sql "CREATE VIEW gfw_traffic_v1 AS SELECT
    concat(CAST(p.boot AS String),'-v-',toString(p.seq)) AS event_id,
    'gfw-vpp-lab' AS device, CAST(p.boot AS String) AS boot, 'isolated' AS namespace, p.at_ms AS at_ms,
    toLowCardinality('vpp') AS kind, p.flow_id AS flow_id, toUInt16(0) AS zone,
    p.src AS src, p.dst AS dst, p.sport AS sport, p.dport AS dport,
    '' AS reply_src, '' AS reply_dst, toUInt16(0) AS reply_sport, toUInt16(0) AS reply_dport,
    p.proto AS proto, false AS nat, toNullable(toUInt64(p.bytes)) AS bytes,
    toNullable(toUInt64(1)) AS packets, CAST(NULL AS Nullable(UInt64)) AS reply_bytes,
    CAST(NULL AS Nullable(UInt64)) AS reply_packets, p.rule AS rule, p.revision AS revision,
    toLowCardinality(if(p.action=1,'drop','egress')) AS action,
    toLowCardinality(if(p.direction=1,'lan','wan')) AS direction,
    toUInt32(0) AS in_ifindex, p.out_ifindex AS out_ifindex
    FROM gfw_vpp_packets_v1 AS p"
  local proof reference mode=${1:-packets} seq_codec= columns=1 expected_proof
  case $mode in
    packets) ;;
    packets-delta) seq_codec='CODEC(Delta(8), LZ4)'; columns=2 ;;
    *) return 2 ;;
  esac
  proof=$(sql "SELECT 'GFW file db_codec','$mode',count(),countIf(compression_codec!=''),
    countIf(name='seq' AND type='UInt64' AND compression_codec='$seq_codec'),
    countIf(name='flow_id' AND type='String' AND compression_codec='CODEC(ZSTD(1))')
    FROM system.columns WHERE database='default' AND table='gfw_vpp_packets_v1' FORMAT TSVRaw") || return 1
  printf -v expected_proof 'GFW file db_codec\t%s\t15\t%s\t1\t1' "$mode" "$columns"
  [[ $proof == "$expected_proof" ]] || return 1
  # Compare every output name, type and position with the unmodified Go DDL.
  reference=$(<ddl.sql)
  [[ $reference == 'CREATE TABLE IF NOT EXISTS gfw_traffic_v1 ('* ]] || return 1
  sql "${reference/gfw_traffic_v1/gfw_reference_v1}"
  local cols="SELECT position,name,type FROM system.columns WHERE database='default' AND table="
  local expected actual
  expected=$(sql "$cols'gfw_reference_v1' ORDER BY position FORMAT TSVRaw") || return 1
  actual=$(sql "$cols'gfw_traffic_v1' ORDER BY position FORMAT TSVRaw") || return 1
  [[ $expected == "$actual" && $(wc -l <<<"$actual") == 28 ]] || return 1
  printf '%s\n' "$proof" 'GFW file packet_schema=15 view=28'
}

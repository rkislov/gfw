CREATE TABLE gfw_vpp_packets_v1 (
  boot FixedString(32), seq UInt64 CODEC(Delta(8), LZ4), at_ms Int64,
  flow_id String CODEC(ZSTD(1)), src String, dst String,
  sport UInt16, dport UInt16, proto UInt8, bytes UInt16, rule String,
  revision Int64, action UInt8, direction UInt8, out_ifindex UInt32,
  CONSTRAINT valid_packet CHECK seq>0 AND action<=1 AND direction<=1
) ENGINE=ReplacingMergeTree
PARTITION BY toYYYYMM(toDateTime(intDiv(at_ms,1000)))
ORDER BY (at_ms,boot,seq)
TTL toDateTime(intDiv(at_ms,1000)) + toIntervalDay(30)
SETTINGS non_replicated_deduplication_window=1024
, fsync_after_insert=1,fsync_part_directory=1,min_rows_to_fsync_after_merge=1;

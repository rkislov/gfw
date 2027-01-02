#!/bin/bash
# Test-only VPP and ClickHouse. Require a private staging directory containing
# the verified GFUD capture and policy files. No live interfaces or storage.
set -euo pipefail
umask 077
[[ ${GFW_AUDIT_LAB:-} == isolated && -s test.pcap && -s smoke/hashes && -s ddl.sql ]]
[[ ${GFW_LAB_WAL_DISK:-0} =~ ^[01]$ ]]
[[ ${GFW_LAB_WAL_OVERLAP:-0} =~ ^[01]$ ]]
[[ ${GFW_LAB_WAL_OVERLAP:-0} == 0 || ${GFW_LAB_WAL_PAIR:-0} == 1 ]]
[[ ${GFW_LAB_WAL_PAIR:-0} =~ ^[01]$ && ${GFW_LAB_WAL_JOIN:-0} =~ ^(0|1|small|adjacent|adjacent-read)$ ]]
[[ ${GFW_LAB_DB_FULL:-0} =~ ^[01]$ ]]
passes=${GFW_FILE_PASSES:-1}
merges=${GFW_LAB_DB_MERGES:-0}
large=${GFW_LAB_WAL_LARGE:-0}
reuse=${GFW_LAB_WAL_REUSE:-0}
[[ $reuse =~ ^[01]$ && ${GFW_LAB_WAL_ZSTD:-0} =~ ^[01]$ ]]
# Opt-in experiment, never set server-wide limits on an installed DB.
merge_io=${GFW_LAB_DB_MERGE_IO:-}
codec=${GFW_LAB_DB_CODEC:-}
pipeline=${GFW_LAB_WAL_PIPELINE:-0}
[[ $pipeline =~ ^[024]$ ]]
if [[ $pipeline != 0 ]]; then
  [[ $pipeline == 2 || ${GFW_LAB_WAL_QUAD:-0} == 1 || ${GFW_LAB_WAL_JOIN:-0} =~ ^adjacent(-read)?$ ]]
  [[ $codec =~ ^packets(-delta)?$ && ${GFW_LAB_WAL_PAIR:-0} == 1 &&
     ${GFW_LAB_WAL_LARGE:-0} == 1 && ${GFW_LAB_WAL_OVERLAP:-0} == 0 ]]
fi
physical=gfw_traffic_v1
read_prefix='SELECT * REPLACE'
if [[ $codec == packets || $codec == packets-delta ]]; then
  [[ -n $merge_io && ${GFW_LAB_DB_FULL:-0} == 1 && ${GFW_LAB_DB_COSTS:-0} == 1 ]]
  physical=gfw_vpp_packets_v1
  read_prefix='SELECT * FROM gfw_vpp_packets_v1'
  source "$(dirname "$0")/../ndpi/wal-packets.sh"
elif [[ -n $codec ]]; then
  [[ -n $merge_io && $codec =~ ^(stock|ids|event|flow)$ ]]
  source "$(dirname "$0")/../ndpi/wal-codec.sh"
fi
bandwidth=0
direct=0
wide=67108864
vertical=1
server_args=()
case "$merge_io" in
  ""|buffered) ;;
  direct) direct=1 ;;
  limited) bandwidth=25165824 ;;
  paced) bandwidth=100663296 ;;
  paced192) bandwidth=201326592 ;;
  horizontal) vertical=0 ;;
  horizontal-limited) vertical=0; bandwidth=25165824 ;;
  compact) wide=1073741824 ;;
  compact-limited) wide=1073741824; bandwidth=25165824 ;;
  *) exit 2 ;;
esac
if [[ -n $merge_io ]]; then
  [[ $merges == 1 ]]
  server_args=(-- "--max_merges_bandwidth_for_server=$bandwidth")
fi
merge_base=${GFW_LAB_DB_MERGE_BASE:-12}
# Keep the same durable DDL in an explicit no-merge control as in
# observed runs. Only the disposable container sees SYSTEM STOP MERGES.
[[ $merge_base == 12 || ( $merge_base == 24 && ${GFW_LAB_DB_FULL:-0} == 1 ) ]]
[[ $passes =~ ^([1-9]|[12][0-9]|3[0-2])$ && $merges =~ ^[01]$ && $large =~ ^[01]$ ]]
if [[ $merges == 1 || $passes != 1 ]]; then
  [[ ${GFW_LAB_DB_COSTS:-0} == 1 && ${GFW_LAB_DB_FULL:-0} == 1 && ${GFW_LAB_WAL_DISK:-0} == 1 ]]
fi
[[ ${GFW_LAB_DB_COSTS:-0} =~ ^[01]$ ]]
[[ ${GFW_LAB_DB_SPREAD:-0} =~ ^[01]$ ]]
(cd smoke && sha256sum -c hashes) >&2
db_cpus=4,5
if [[ ${GFW_LAB_DB_SPREAD:-0} == 1 ]]; then db_cpus=4,5,7; fi
placement=${GFW_LAB_DB_PLACEMENT:-}
if [[ -n $placement ]]; then
  [[ ${GFW_LAB_DB_SPREAD:-0} == 1 && ${GFW_LAB_WAL_PAIR:-0} == 1 ]]
  case "$placement" in
    shared|helper) ;;
    elastic|priority) db_cpus=3,4,5,7 ;;
    *) exit 2 ;;
  esac
fi
coalesce=${GFW_LAB_WAL_COALESCE:-0}
[[ $coalesce =~ ^[01]$ ]]
if [[ $coalesce == 1 ]]; then
  [[ $large == 1 && ${GFW_LAB_WAL_JOIN:-0} =~ ^adjacent(-read)?$ ]]
fi
quad=${GFW_LAB_WAL_QUAD:-0}
[[ $quad =~ ^[01]$ ]]
if [[ $quad == 1 ]]; then
  [[ -n $placement && $large == 1 && ${GFW_LAB_WAL_JOIN:-0} =~ ^(0|adjacent(-read)?)$ ]]
fi
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus="$db_cpus" docker.io/clickhouse/clickhouse-server:25.8 "${server_args[@]}")
[[ $db =~ ^[0-9a-f]{64}$ ]]
wal_dir=
profile=()
cleanup() {
  local rc=$?
  podman stop --ignore -t 10 "$db" >/dev/null || rc=1
  # Never discard unconfirmed data. A nonempty directory blocks the next run.
  if [[ -n $wal_dir ]]; then rmdir -- "$wal_dir" || rc=1; fi
  if declare -F wal_volume_close >/dev/null; then wal_volume_close >&2 || rc=1; fi
  exit "$rc"
}
trap cleanup EXIT
if [[ ${GFW_LAB_WAL_DISK:-0} == 1 ]]; then
  echo 'GFW requested WAL ext4' >&2
  source "$(dirname "$0")/../ndpi/wal-volume.sh"
  wal_volume_open >&2
  wal_dir=$(mktemp -d "$wal_mount/gfw-flow.XXXXXXXX")
  profile=(-e GFW_LAB_WAL_DISK=1 -v "$wal_dir:/var/lib/gfw-vpp-wal:rw")
fi
sql() { podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100}; do
  if sql 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .3
done
if [[ ${GFW_LAB_DB_FULL:-0} == 1 ]]; then
  # Apply the durable lab layout only to this new table.
  layout=
  if [[ -n $merge_io ]]; then
    [[ $(sql "SELECT value FROM system.server_settings WHERE name='max_merges_bandwidth_for_server'") == "$bandwidth" ]]
    layout=",min_merge_bytes_to_use_direct_io=$direct,enable_vertical_merge_algorithm=$vertical"
  fi
  ddl=$(<ddl.sql)
  if [[ $codec == packets || $codec == packets-delta ]]; then
    ddl=$(gfw_packets_ddl "$codec")
  elif [[ -n $codec ]]; then
    ddl=$(gfw_codec_ddl "$codec" "$ddl")
  fi
  sql "$ddl, merge_selector_base=$merge_base,min_bytes_for_wide_part=$wide,
       fsync_after_insert=1,fsync_part_directory=1,min_rows_to_fsync_after_merge=1$layout"
  schema=$(sql "SHOW CREATE TABLE $physical FORMAT TSVRaw")
  for option in merge_selector_base="$merge_base" min_bytes_for_wide_part="$wide" fsync_after_insert=1 fsync_part_directory=1 min_rows_to_fsync_after_merge=1; do
    [[ "${schema// /}," == *"$option,"* ]]
  done
  if [[ -n $merge_io ]]; then
    [[ "${schema// /}," == *"min_merge_bytes_to_use_direct_io=$direct,"* ]]
    [[ "${schema// /}," == *"enable_vertical_merge_algorithm=$vertical,"* ]]
    echo "GFW file merge_io=$merge_io direct=$direct bandwidth=$bandwidth" >&2
  fi
  if [[ $codec == packets || $codec == packets-delta ]]; then
    gfw_packets_view "$codec" >&2
  elif [[ -n $codec ]]; then
    gfw_codec_check "$codec" >&2
  fi
  echo 'GFW file db_full=1' >&2
  echo "GFW file merge_base=$merge_base" >&2
else
  sql "$(<ddl.sql)"
fi
if [[ $merges == 0 ]]; then sql "SYSTEM STOP MERGES $physical"; fi
if [[ ${GFW_LAB_DB_SPREAD:-0} == 1 ]]; then
  db_mask=4-5,7
  if [[ $placement == elastic || $placement == priority ]]; then db_mask=3-5,7; fi
  if [[ $placement == priority ]]; then
    # Change only the disposable VPP cgroup. The senders run on 4,5,7,
    # leaving CPU 3 to the encoder and the ClickHouse worker pool.
    weight=$(podman exec "$db" cat /sys/fs/cgroup/cpu.weight)
    [[ $weight == 100 ]]
    echo "GFW file db_weight=$weight" >&2
    profile+=(--cpu-shares=16384)
  fi
  [[ $(podman exec "$db" awk '/^Cpus_allowed_list:/{print $2}' /proc/self/status) == "$db_mask" ]]
  if [[ -n $placement ]]; then
    echo "GFW file placement=$placement db=$db_cpus" >&2
  else
    echo 'GFW file db_spread=1' >&2
  fi
fi
# Monotonic VPP and realtime part_log share the host clocks. Bracket
# the run and record a bound on the clock read interval, without packets.
db_clock() {
  if [[ ${GFW_LAB_DB_COSTS:-0} == 1 ]]; then
    python3 -IS -c 'import time
a = time.monotonic_ns()
now = time.time_ns()
b = time.monotonic_ns()
print("GFW file db_clock", a, now, b)' >&2
  fi
}
# The virtual disk also serves the OS. Capture its activity separately
# from the WAL loop device before the independent post-run verification.
storage_sample() {
  [[ -n $codec ]] || return 0
  local layer stat
  for layer in disk wal; do
    if [[ $layer == wal ]]; then stat=/sys/block/${wal_loop##*/}/stat
    else stat=/sys/dev/block/$wal_backing/stat; fi
    awk -v layer="$layer" -v point="$1" 'NF>=11 {print "GFW file storage",layer,point,$3,$5,$7,$8,$10,$11}' "$stat" >&2
  done
}
storage_sample begin
db_clock
status=0
[[ ${GFW_LAB_WAL_GIB:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_GIB:-0} == 1 ]]; then
  profile+=(--cap-add=IPC_LOCK -e GFW_LAB_WAL_GIB=1)
fi
podman run --rm --network "container:$db" --pull=never --memory=2g --cpuset-cpus=1-7 \
  -e GFW_LAB_WAL_QUAD="$quad" -e GFW_LAB_DB_PLACEMENT="$placement" -e GFW_LAB_WAL_ZSTD="${GFW_LAB_WAL_ZSTD:-0}" -e GFW_LAB_WAL_REUSE="$reuse" -e GFW_LAB_WAL_LARGE="$large" -e GFW_FILE_PASSES="$passes" -e GFW_LAB_DB_SPREAD="${GFW_LAB_DB_SPREAD:-0}" \
  -e GFW_LAB_WAL_COALESCE="$coalesce" -e GFW_LAB_WAL_OVERLAP="${GFW_LAB_WAL_OVERLAP:-0}" \
  -e GFW_LAB_WAL_PIPELINE="$pipeline" \
  -e GFW_LAB_WAL_PAIR="${GFW_LAB_WAL_PAIR:-0}" -e GFW_LAB_WAL_JOIN="${GFW_LAB_WAL_JOIN:-0}" \
  "${profile[@]}" -e GFW_AUDIT_LAB=isolated -e GFW_FILE_MBPS="${GFW_FILE_MBPS:-1000}" -v "$PWD:/tmp/gfwinput:ro" --entrypoint bash localhost/gfw-vpp:202nft \
  /tmp/gfwinput/flow-boot.sh | while IFS= read -r line; do
    printf '%s\n' "$line" >&2
    if [[ $line == 'GFW rejected prefix='* ]]; then printf '%s\n' "$line"; fi
  done || status=$?
# Exit 42 still rejects the rate. Keep this isolated database alive long
# enough to independently check its physical inputs and export the prefix.
[[ $status == 0 || $status == 42 ]] || exit "$status"
db_clock
storage_sample drain
if [[ ${GFW_LAB_DB_COSTS:-0} == 1 ]]; then
  # Read only this private container's completed requests after the timed
  # interval. Do not mix the separate external audit with VPP readback.
  if [[ $merges == 1 ]]; then
    # Freeze a stable view after WAL drain. Do not count post-test merges
    # as concurrent. Interrupted or incomplete merges invalidate the run.
    deadline=$((SECONDS+90))
    while true; do
      pending=$(sql "SELECT count() FROM system.merges WHERE database='default' AND table='$physical'")
      [[ $pending == 0 ]] && break
      if (( SECONDS >= deadline )); then
        echo "GFW file merge timeout pending=$pending" >&2
        exit 1
      fi
      sleep .5
    done
    sql "SYSTEM STOP MERGES $physical"
    storage_sample frozen
    [[ $(sql "SELECT count() FROM system.merges WHERE database='default' AND table='$physical'") == 0 ]]
  fi
  sql "SYSTEM FLUSH LOGS"
  # A ReplacingMergeTree can hide identical rows. Count physical inputs
  # separately and reconcile every completed merge with its source parts.
  sql "WITH (SELECT max(event_time_microseconds) FROM system.query_log
       WHERE type='QueryFinish' AND is_initial_query AND query_kind='Select'
       AND position(query,'PREWHERE at_ms BETWEEN')!=0 AND position(query,'FORMAT Native')!=0) AS last_read
    SELECT 'GFW file db_parts', $merges,
      countIf(event_type='NewPart'), sumIf(rows,event_type='NewPart'),
      countIf(event_type='MergePartsStart'),countIf(event_type='MergeParts'),
      countIf(event_type='MergePartsStart' AND event_time_microseconds<=last_read),
      sumIf(length(merged_from),event_type='MergeParts'),
      sumIf(read_rows,event_type='MergeParts'),sumIf(rows,event_type='MergeParts'),
      sumIf(duration_ms,event_type='MergeParts'),
      sumIf(size_in_bytes,event_type='NewPart'), sumIf(size_in_bytes,event_type='MergeParts'),
      countIf(error!=0 OR event_type NOT IN ('NewPart','MergePartsStart','MergeParts','RemovePart')),
      (SELECT count() FROM system.parts WHERE database='default' AND table='$physical' AND active),
      (SELECT sum(rows) FROM system.parts WHERE database='default' AND table='$physical' AND active)
    FROM system.part_log WHERE database='default' AND table='$physical' FORMAT TSVRaw" >&2
  if [[ $merges == 1 ]]; then
    sql "SELECT 'GFW file db_merge', countIf(event_type='MergePartsStart'),
         countIf(event_type='MergeParts'),
         minIf(toUnixTimestamp64Micro(event_time_microseconds),event_type='MergePartsStart'),
         maxIf(toUnixTimestamp64Micro(event_time_microseconds),event_type='MergeParts'),
         sumIf(duration_ms,event_type='MergeParts')
         FROM system.part_log WHERE database='default' AND table='$physical'
           AND event_type IN ('MergePartsStart','MergeParts')
         GROUP BY part_name ORDER BY 4 FORMAT TSVRaw" >&2
    if [[ -n $merge_io ]]; then
      if [[ -n $codec ]]; then
        sql "SELECT 'GFW file db_volume',count(),sum(rows),sum(bytes_on_disk),
            sum(data_compressed_bytes),sum(data_uncompressed_bytes)
          FROM system.parts WHERE database='default' AND table='$physical' AND active FORMAT TSVRaw" >&2
      fi
      sql "SELECT 'GFW file db_algorithm', $vertical,
             countIf(merge_algorithm='Horizontal'), countIf(merge_algorithm='Vertical')
           FROM system.part_log WHERE database='default' AND table='$physical'
             AND event_type='MergeParts' FORMAT TSVRaw" >&2
      sql "SELECT 'GFW file db_layout', $wide,
             countIf(level=0), countIf(level>0 AND part_type='Compact'),
             countIf(level>0 AND part_type='Wide'), sumIf(rows, level=0),
             sumIf(rows, level>0 AND part_type='Compact'), sumIf(rows, level>0 AND part_type='Wide')
           FROM system.parts WHERE database='default' AND table='$physical' AND active FORMAT TSVRaw" >&2
      # Neither a setting nor an INSERT latency alone attests the I/O
      # path. Export per-part costs and timestamps, never part names.
      sql "SELECT 'GFW file db_io', toUnixTimestamp64Micro(event_time_microseconds),
           if(event_type='NewPart','new','merge'), length(merged_from), rows, size_in_bytes,
           ProfileEvents['CreatedReadBufferDirectIO'],ProfileEvents['CreatedReadBufferDirectIOFailed'],
           ProfileEvents['MergesThrottlerBytes'],ProfileEvents['MergesThrottlerSleepMicroseconds'],
           ProfileEvents['FileSync'],ProfileEvents['DirectorySync'],
           ProfileEvents['FileSyncElapsedMicroseconds'],ProfileEvents['DirectorySyncElapsedMicroseconds'],
           ProfileEvents['OSReadBytes'],ProfileEvents['OSWriteBytes'],ProfileEvents['OSIOWaitMicroseconds'],
           ProfileEvents['UserTimeMicroseconds'],ProfileEvents['SystemTimeMicroseconds']
           FROM system.part_log WHERE database='default' AND table='$physical'
             AND event_type IN ('NewPart','MergeParts')
           ORDER BY event_time_microseconds, event_type='MergeParts', part_name FORMAT TSVRaw" >&2
    fi
  fi
  sql "SELECT 'GFW file db_cost', if(query_kind='Insert','insert','verify') stage,
    count(), sum(if(query_kind='Insert',written_rows,result_rows)), sum(query_duration_ms),
    sum(ProfileEvents['UserTimeMicroseconds']),sum(ProfileEvents['SystemTimeMicroseconds']),
    sum(ProfileEvents['OSCPUWaitMicroseconds']),sum(ProfileEvents['OSIOWaitMicroseconds']),
    sum(ProfileEvents['DelayedInsertsMilliseconds']), sum(ProfileEvents['FileSync']),
    sum(ProfileEvents['FileSyncElapsedMicroseconds']),sum(ProfileEvents['DirectorySync']),
    sum(ProfileEvents['DirectorySyncElapsedMicroseconds']),sum(ProfileEvents['SelectedParts']),
    sum(ProfileEvents['SelectedMarks']),sum(read_rows),sum(read_bytes)
    FROM system.query_log WHERE type='QueryFinish' AND is_initial_query AND position(query,'$physical')!=0
    AND (query_kind='Insert' OR (query_kind='Select' AND startsWith(query,'$read_prefix') AND position(query,'PREWHERE at_ms BETWEEN')!=0
      AND position(query,'FORMAT Native')!=0))
    GROUP BY stage ORDER BY stage FORMAT TSVRaw" >&2
fi
if [[ $codec == packets || $codec == packets-delta ]]; then
  # The independent export below checks packet-specific columns. Verify
  # every expanded invariant too, after the measured delivery window.
  sql "SELECT 'GFW file packet_view',count(),countIf(device!='gfw-vpp-lab'
        OR boot!='00000000000000000000000000000238' OR namespace!='isolated'
        OR at_ms<=0 OR kind!='vpp' OR zone!=0 OR reply_src!='' OR reply_dst!=''
        OR reply_sport!=0 OR reply_dport!=0 OR nat OR packets!=1 OR isNull(packets)
        OR isNull(bytes) OR NOT isNull(reply_bytes) OR NOT isNull(reply_packets)
        OR in_ifindex!=0 OR out_ifindex!=if(direction='wan',1,2))
       FROM gfw_traffic_v1 SETTINGS max_threads=1 FORMAT TSVRaw" >&2
fi
# Use a numeric serial for the memory-bounded cardinality check on long
# captures. The independent stream verifier also checks every full ID.
key=event_id
if ((passes>1)); then key='toUInt64(substring(event_id,36))'; fi
sql "SELECT count(),uniqExact($key),countIf(action='drop') FROM gfw_traffic_v1 SETTINGS max_threads=1" >&2
sql "SELECT event_id,direction,action,rule,src,dst,sport,dport,bytes,packets,proto,revision,flow_id
     FROM gfw_traffic_v1 ORDER BY toUInt64(substring(event_id,36))
     SETTINGS max_threads=1,max_bytes_before_external_sort=268435456 FORMAT TSVRaw"
exit "$status"

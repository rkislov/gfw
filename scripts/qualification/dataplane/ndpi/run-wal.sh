#!/bin/bash
# Disposable ClickHouse only. No host network, mounts of live storage or
# changes to installed VPP. The fixture intentionally kills its writer.
set -euo pipefail
stage=${1:?usage: run-wal.sh /absolute/path/to/stage}
[[ ${GFW_AUDIT_LAB:-} == isolated && $stage == /* && $stage != / && $stage != *:* ]]
for path in gfw_wal_native.h gfw_wal_columns.h wal-test.c ddl.sql; do
  [[ -f $stage/$path && -s $stage/$path ]]
done
codec=${GFW_LAB_DB_CODEC:-}
physical=gfw_traffic_v1
if [[ $codec == packets || $codec == packets-delta ]]; then
  [[ ${GFW_LAB_DB_FULL:-0} == 1 && ${GFW_LAB_WAL_PAIR:-0} == 1 && ${GFW_LAB_WAL_JOIN:-0} == adjacent-read ]]
  source "$(dirname "$0")/wal-packets.sh"
  physical=gfw_vpp_packets_v1
  ddl=$(gfw_packets_ddl "$codec")
elif [[ -n $codec ]]; then
  [[ ${GFW_LAB_DB_FULL:-0} == 1 ]]
  source "$(dirname "$0")/wal-codec.sh"
  ddl=$(gfw_codec_ddl "$codec" "$(<"$stage/ddl.sql")")
else
  ddl=$(<"$stage/ddl.sql")
fi
profile=()
expected=131072
case ${GFW_TEST_BOUNDED:-0} in
  0) ;;
  volume) profile=(-e GFW_TEST_BOUNDED=1 -e GFW_TEST_BACKLOG=1 -e GFW_TEST_VOLUME=1);expected=1187840 ;;
  backlog) profile=(-e GFW_TEST_BOUNDED=1 -e GFW_TEST_BACKLOG=1);expected=270336 ;;
  pages) profile=(-e GFW_TEST_BOUNDED=1 -e GFW_TEST_PAGES=1);expected=262656 ;;
  1|adaptive) profile=(-e GFW_TEST_BOUNDED="$GFW_TEST_BOUNDED") ;;
  *) exit 2 ;;
esac
cpus=1,6,7
[[ ${GFW_LAB_WAL_ZSTD:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_ZSTD:-0} == 1 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} != 0 ]]
  profile+=(-e GFW_LAB_WAL_ZSTD=1)
fi
[[ ${GFW_LAB_WAL_REUSE:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_REUSE:-0} == 1 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} != 0 ]]
  profile+=(-e GFW_LAB_WAL_REUSE=1)
fi
[[ ${GFW_LAB_WAL_LARGE:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_LARGE:-0} == 1 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} =~ ^(1|backlog|volume|pages)$ ]]
  profile+=(-e GFW_LAB_WAL_LARGE=1)
fi
[[ ${GFW_LAB_WAL_JOIN:-0} =~ ^(0|1|small|adjacent|adjacent-read)$ ]]
if [[ ${GFW_LAB_WAL_JOIN:-0} != 0 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} != 0 ]]
  profile+=(-e GFW_LAB_WAL_JOIN="$GFW_LAB_WAL_JOIN")
fi
[[ ${GFW_LAB_WAL_COALESCE:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_COALESCE:-0} == 1 ]]; then
  [[ ${GFW_LAB_WAL_JOIN:-0} =~ ^adjacent(-read)?$ && ${GFW_LAB_WAL_LARGE:-0} == 1 ]]
  profile+=(-e GFW_LAB_WAL_COALESCE=1)
fi
[[ ${GFW_LAB_WAL_QUAD:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_QUAD:-0} == 1 ]]; then
  [[ ${GFW_LAB_WAL_JOIN:-0} =~ ^(0|adjacent(-read)?)$ && ${GFW_LAB_WAL_LARGE:-0} == 1 ]]
  profile+=(-e GFW_LAB_WAL_QUAD=1)
fi
[[ ${GFW_LAB_WAL_PIPELINE:-0} =~ ^[024]$ ]]
if [[ ${GFW_LAB_WAL_PIPELINE:-0} != 0 ]]; then
  [[ $codec =~ ^packets(-delta)?$ && ${GFW_LAB_WAL_PAIR:-0} == 1 &&
     ${GFW_LAB_WAL_LARGE:-0} == 1 && ${GFW_LAB_WAL_OVERLAP:-0} == 0 ]]
  profile+=(-e GFW_LAB_WAL_PIPELINE="$GFW_LAB_WAL_PIPELINE")
fi
[[ ${GFW_LAB_WAL_OVERLAP:-0} =~ ^[01]$ ]]
if [[ ${GFW_LAB_WAL_OVERLAP:-0} == 1 ]]; then
  [[ ${GFW_LAB_WAL_PAIR:-0} == 1 ]]
  profile+=(-e GFW_LAB_WAL_OVERLAP=1)
fi
if [[ ${GFW_LAB_WAL_PAIR:-0} == 1 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} != 0 ]]
  cpus=1,3,6,7
  profile+=(-e GFW_LAB_WAL_PAIR=1)
fi
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus=4,5 \
  docker.io/clickhouse/clickhouse-server:25.8)
[[ $db =~ ^[0-9a-f]{64}$ ]]
wal_dir=
cleanup() {
  local rc=$?
  podman stop --ignore -t 10 "$db" >/dev/null || rc=1
  if [[ -n $wal_dir ]];then rmdir -- "$wal_dir" || rc=1;fi
  if [[ ${GFW_TEST_BOUNDED:-0} == volume ]] && declare -F wal_volume_close >/dev/null;then wal_volume_close || rc=1;fi
  exit "$rc"
}
trap cleanup EXIT
if [[ ${GFW_TEST_BOUNDED:-0} == volume ]];then
  source "$(dirname "$0")/wal-volume.sh"
  wal_volume_open
  wal_dir=$(mktemp -d "$wal_mount/gfw-native-test.XXXXXXXX")
  (( $(stat -f -c %a "$wal_dir") * $(stat -f -c %S "$wal_dir") >= 7*1024*1024*1024 ))
  profile+=(-v "$wal_dir:/var/lib/gfw-vpp-wal:rw")
fi
sql() { podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100}; do
  if sql 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .3
done
if [[ ${GFW_LAB_DB_FULL:-0} == 1 ]]; then
  [[ ${GFW_TEST_BOUNDED:-0} == volume || ${GFW_TEST_BOUNDED:-0} == backlog ]]
  sql "$ddl, merge_selector_base=12,min_bytes_for_wide_part=67108864,
       fsync_after_insert=1,fsync_part_directory=1,min_rows_to_fsync_after_merge=1"
  schema=$(sql "SHOW CREATE TABLE $physical FORMAT TSVRaw")
  for option in merge_selector_base=12 min_bytes_for_wide_part=67108864 fsync_after_insert=1 fsync_part_directory=1 min_rows_to_fsync_after_merge=1; do
    [[ ${schema// /} == *"$option"* ]]
  done
  if [[ $codec == packets || $codec == packets-delta ]]; then
    (cd "$stage" && gfw_packets_view "$codec")
  elif [[ -n $codec ]]; then
    gfw_codec_check "$codec"
  fi
  echo 'WAL database full=1'
else
  sql "$ddl"
fi
if [[ ( ${GFW_LAB_WAL_JOIN:-0} != 0 || ${GFW_LAB_DB_FULL:-0} == 1 ) && ${GFW_TEST_BOUNDED:-0} != pages ]]; then
  sql "SYSTEM STOP MERGES $physical"
fi
podman run --rm --network "container:$db" --pull=never --memory=1g --cpuset-cpus="$cpus" \
  "${profile[@]}" -e GFW_TEST_DB_CODEC="$codec" -e GFW_AUDIT_LAB=isolated -v "$stage:/lab:ro" -w /lab --entrypoint bash \
  localhost/gfw-vpp:202nft -euc '
    tag=()
    if [[ $GFW_TEST_DB_CODEC == packets || $GFW_TEST_DB_CODEC == packets-delta ]]; then tag+=(-DGFW_WAL_PACKET_V1);fi
    if [[ -f gfw_wal_tag.c && $(uname -m) == x86_64 ]]; then
      cc -O3 -march=x86-64 -msha -mssse3 -msse4.2 -mno-popcnt -fPIC -c gfw_wal_tag.c -o /tmp/wal-tag.o
      tag+=(/tmp/wal-tag.o)
    fi
    cc -std=gnu11 -O3 -Wall -o /tmp/wal-test wal-test.c "${tag[@]}" -pthread -ldl -lvppinfra
    timeout 150 stdbuf -oL /tmp/wal-test
  '
slow="startsWith(event_id,'11111111111111111111111111111111-v-')"
joined="startsWith(event_id,'22222222222222222222222222222222-v-')"
if [[ ${GFW_LAB_WAL_JOIN:-0} != 0 ]]; then
  checked=$(sql "SELECT count(),uniqExact(event_id),countIf(direction='wan' AND action='egress'),countIf(direction='lan' AND action='drop')
    FROM gfw_traffic_v1 WHERE $joined")
  printf 'WAL joined recovery rows, unique, wan, lan\t%s\n' "$checked"
  if [[ $GFW_LAB_WAL_JOIN == adjacent-read ]]; then
    [[ $checked == $'24\t24\t12\t12' ]]
  else
    [[ $checked == $'20\t20\t10\t10' ]]
  fi
fi
wire="startsWith(event_id,'33333333333333333333333333333333-v-')"
if [[ $codec != packets && $codec != packets-delta && ${GFW_LAB_WAL_REUSE:-0} == 1 ]]; then
  checked=$(sql "SELECT count(),uniqExact(event_id),min(toUInt64(substring(event_id,36))),max(toUInt64(substring(event_id,36)))
    FROM gfw_traffic_v1 WHERE $wire")
  printf 'WAL wire rows, unique, first, last\t%s\n' "$checked"
  [[ $checked == $'21506\t21506\t1\t21506' ]]
else
  [[ $(sql "SELECT count() FROM gfw_traffic_v1 WHERE $wire") == 0 ]]
fi
rows=$(sql "SELECT count(),uniqExact(event_id),countIf(action='drop'),countIf(direction='wan')
 FROM gfw_traffic_v1 WHERE NOT $slow AND NOT $joined AND NOT $wire")
printf 'WAL rows, unique, drop, wan\t%s\n' "$rows"
if [[ $codec == packets || $codec == packets-delta ]]; then
  [[ $rows == $'65538\t65538\t32769\t32769' ]]
else
  [[ $rows == $'65552\t65552\t8\t65544' ]]
fi
held=$(sql "SELECT count(),uniqExact(event_id),min(seq),max(seq),
 countIf(direction='wan' AND action='egress' AND seq%2=1),
 countIf(direction='lan' AND action='drop' AND seq%2=0)
 FROM (SELECT event_id,direction,action,toUInt64(substring(event_id,36)) AS seq
 FROM gfw_traffic_v1 WHERE $slow)")
printf 'WAL slow rows, unique, first, last, odd WAN egress, even LAN drop\t%s\n' "$held"
proof=$(sql "SELECT countIf(revision=if(seq%2=1,217,218)
 AND f[14]=if(seq%2=1,'010100000100','010200000002') AND length(f)=14)
 FROM (SELECT toUInt64(substring(event_id,36)) AS seq,revision,splitByChar('|',flow_id) AS f
 FROM gfw_traffic_v1 WHERE $slow)")
printf 'WAL slow decision receipts verified=%s\n' "$proof"
[[ $proof == "$expected" ]]
half=$((expected/2))
[[ $held == "$(printf '%s\t%s\t1\t%s\t%s\t%s' "$expected" "$expected" "$expected" "$half" "$half")" ]]

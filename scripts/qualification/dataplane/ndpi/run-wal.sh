#!/bin/bash
# Disposable ClickHouse only. No host network, mounts of live storage or
# changes to installed VPP. The fixture intentionally kills its writer.
set -euo pipefail
stage=${1:?usage: run-wal.sh /absolute/path/to/stage}
[[ ${GFW_AUDIT_LAB:-} == isolated && $stage == /* && $stage != / && $stage != *:* ]]
for path in gfw_wal_native.h gfw_wal_columns.h wal-test.c ddl.sql; do
  [[ -f $stage/$path && -s $stage/$path ]]
done
profile=()
case ${GFW_TEST_BOUNDED:-0} in
  0) ;;
  1|adaptive) profile=(-e GFW_TEST_BOUNDED="$GFW_TEST_BOUNDED") ;;
  *) exit 2 ;;
esac
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus=4,5 \
  docker.io/clickhouse/clickhouse-server:25.8)
[[ $db =~ ^[0-9a-f]{64}$ ]]
trap 'podman stop --ignore -t 10 "$db" >/dev/null' EXIT
sql() { podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100}; do
  if sql 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .3
done
sql "$(<"$stage/ddl.sql")"
podman run --rm --network "container:$db" --pull=never --memory=1g --cpuset-cpus=1,6,7 \
  "${profile[@]}" -e GFW_AUDIT_LAB=isolated -v "$stage:/lab:ro" -w /lab --entrypoint bash \
  localhost/gfw-vpp:202nft -euc '
    cc -std=gnu11 -O3 -Wall -o /tmp/wal-test wal-test.c -pthread -ldl -lvppinfra
    timeout 90 stdbuf -oL /tmp/wal-test
  '
slow="startsWith(event_id,'11111111111111111111111111111111-v-')"
rows=$(sql "SELECT count(),uniqExact(event_id),countIf(action='drop'),countIf(direction='wan')
 FROM gfw_traffic_v1 WHERE NOT $slow")
printf 'WAL rows, unique, drop, wan\t%s\n' "$rows"
[[ $rows == $'65552\t65552\t8\t65544' ]]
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
[[ $proof == 131072 ]]
[[ $held == $'131072\t131072\t1\t131072\t65536\t65536' ]]

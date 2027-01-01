#!/bin/bash
# Test-only VPP and ClickHouse. Require a private staging directory containing
# the verified GFUD capture and policy files. No live interfaces or storage.
set -euo pipefail
umask 077
[[ ${GFW_AUDIT_LAB:-} == isolated && -s test.pcap && -s smoke/hashes && -s ddl.sql ]]
[[ ${GFW_LAB_WAL_DISK:-0} =~ ^[01]$ ]]
(cd smoke && sha256sum -c hashes) >&2
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus=4,5 docker.io/clickhouse/clickhouse-server:25.8)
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
sql "$(<ddl.sql)"
sql "SYSTEM STOP MERGES gfw_traffic_v1"
podman run --rm --network "container:$db" --pull=never --memory=2g --cpuset-cpus=1,2,3,6,7 \
  "${profile[@]}" -e GFW_AUDIT_LAB=isolated -e GFW_FILE_MBPS="${GFW_FILE_MBPS:-1000}" -v "$PWD:/tmp/gfwinput:ro" --entrypoint bash localhost/gfw-vpp:202nft \
  /tmp/gfwinput/flow-boot.sh >&2
sql "SELECT count(),uniqExact(event_id),countIf(action='drop') FROM gfw_traffic_v1" >&2
sql "SELECT event_id,direction,action,rule,src,dst,sport,dport,bytes,packets,proto,revision,flow_id
     FROM gfw_traffic_v1 ORDER BY toUInt64(substring(event_id,36)) FORMAT TSVRaw"

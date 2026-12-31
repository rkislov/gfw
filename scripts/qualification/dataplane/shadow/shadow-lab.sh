#!/bin/bash
# Run from a staged directory containing the matching VPP plugin, compiler,
# collector and shadow-{live.sh,live.py,pcap.py}. Local Podman images only.
set -euo pipefail
umask 077
[[ $EUID == 0 && ( ${1:-} == smoke || ${1:-} == recovery ) ]]
test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -gt 5300000
for f in collector gfw_audit_plugin.so linux-compiler shadow-live.sh shadow-live.py shadow-pcap.py; do
  test -s "$f"
done
test -x ./collector && test -x ./linux-compiler || exit 1
work=$(mktemp -d "$PWD/trial-XXXXXXXX")
stage=$work/stage
echo "Trial $work"
mkdir "$stage" "$work/wal" "$work/sync"
cp collector gfw_audit_plugin.so linux-compiler shadow-live.sh shadow-live.py shadow-pcap.py "$stage/"
db=$(podman run --network none --pull=never --rm --cpuset-cpus=4,5 --memory=3g -d docker.io/clickhouse/clickhouse-server:25.8)
cleanup() {
  set +e
  podman unpause "$db" >/dev/null 2>&1
  if [[ -s "$work/engine.cid" ]]; then
    podman stop -t 10 --cidfile "$work/engine.cid" >/dev/null 2>&1
  fi
  podman stop -t 25 "$db" >/dev/null
}
trap cleanup EXIT
for i in {1..50}; do
  if podman exec "$db" clickhouse-client -q 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .5
done
podman exec "$db" clickhouse-client -q 'SELECT version()'
engine() {
  podman run --network "container:$db" --rm --pull=never --cpuset-cpus=1-7 --memory=1900m \
    --ulimit memlock=536870912:536870912 --cap-add=NET_ADMIN --cap-add=NET_RAW \
    --cidfile "$work/$1.cid" -e GFW_SHADOW_RECOVER="$2" -e GFW_SHADOW_TEST=private-container \
    -e GFW_AUDIT_LAB=isolated -e GFW_DIRECT_LAB=1 -e GFW_AUDIT_ASYNC=1 \
    -e GFW_PACKET_WAL=segments -e GFW_LAB_QUEUE_MODE=economy \
    -v "$stage:/stage:ro" -v "$work/sync:/sync:rw" -v "$work/wal:/var/lib/gfw-gateway:rw" \
    --entrypoint /bin/bash localhost/gfw-vpp:202nft /stage/shadow-live.sh "$1"
}
if [[ $1 == recovery ]]; then
  engine engine 1 &
  child=$!
  for i in {1..200}; do
    if [[ -e "$work/sync/pause" ]]; then break; fi
    kill -0 "$child"
    sleep .2
  done
  test -e "$work/sync/pause"
  podman pause "$db" >/dev/null
  touch "$work/sync/paused"
  wait "$child"
  podman unpause "$db" >/dev/null
  test "$(podman exec "$db" clickhouse-client -q 'SELECT count() FROM gfw_traffic_v1')" = 0
  engine replay 0
else
  engine engine 0
fi
podman exec "$db" clickhouse-client -q 'SELECT direction, action, rule, count(), uniqExact(event_id) FROM gfw_traffic_v1 GROUP BY ALL'

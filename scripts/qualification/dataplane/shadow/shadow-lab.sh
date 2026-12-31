#!/bin/bash
# Run from a staged directory containing the matching VPP plugin, compiler,
# collector and shadow-{live.sh,live.py,pcap.py}. Local Podman images only.
set -euo pipefail
umask 077
[[ $EUID == 0 && ( ${1:-} == smoke || ${1:-} == recovery ) ]]
mode=${2:-plain}
[[ $mode == plain || $mode == scalar || $mode == hs ]]
ips=${3:-image}
[[ $ips == image || $ips == host8 ]]
rules=${4:-3}

profile=${5:-markers}
case $profile in
  markers) [[ $rules == 3 || $rules == 64 ]];;
  full) [[ $rules == 64 && $mode != plain ]];;
  mixed) [[ $rules == 48 && $mode != plain ]];;
  tcp) [[ $rules == 4 && $mode != plain ]];;
  *) exit 1;;
esac
disk=${6:-normal}
[[ $# -le 6 && ( $disk == normal || ( $disk == slow && $mode != plain ) ) ]]
test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -gt 5300000
files=(collector gfw_audit_plugin.so linux-compiler shadow-live.sh shadow-live.py shadow-pcap.py)
if [[ $profile == tcp || $profile == mixed ]]; then files+=(tcp-pcap.py); fi
if [[ $mode != plain ]]; then files+=(shadow-inline.py trace.py receipts.py); fi
for f in "${files[@]}"; do
  test -s "$f"
done
test -x ./collector && test -x ./linux-compiler || exit 1
work=$(mktemp -d "$PWD/trial-XXXXXXXX")
stage=$work/stage
echo "Trial $work"
mkdir "$stage" "$work/wal" "$work/sync"
cp "${files[@]}" "$stage/"
if [[ $disk == slow ]]; then
  test -x ./collector-slow
  cp ./collector-slow "$stage/collector"
fi
sha256sum "$stage/collector"
# Optionally use the host's Suricata 8 binary and its precise runtime ABI.
# It still runs inside the isolated container with no host devices or config.
bind=()
mem=1900m
if [[ $profile == full || $profile == mixed ]]; then
  test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -gt 9600000
  [[ -f all.rules.gz && ! -L all.rules.gz ]]
  bind+=(-v "$PWD/all.rules.gz:/opt/all.rules.gz:ro")
  mem=5300m
fi
if [[ $ips == host8 ]]; then
  /usr/bin/suricata -V | grep -E 'version 8\.'
  bind+=(-v /usr/bin/suricata:/opt/ips8/suricata:ro)
  while read -r lib; do
    [[ $lib =~ ^/(usr/)?lib(64|/x86_64-linux-gnu)/[a-zA-Z0-9._+-]+$ && -f $lib ]]
    bind+=(-v "$lib:/opt/ips8/lib/${lib##*/}:ro")
  done < <(ldd /usr/bin/suricata | awk '$2=="=>" && $3~/^\// {print $3} $1~/^\/lib64\// {print $1}')
fi
db=$(podman run --network none --pull=never --rm --cpuset-cpus=4,5 --memory=3g -d docker.io/clickhouse/clickhouse-server:25.8)
cleanup() {
  set +e
  podman unpause "$db" >/dev/null 2>&1
  for cid in "$work/engine.cid" "$work/replay.cid"; do
    if [[ -s "$cid" ]]; then
      podman stop -t 10 --cidfile "$cid" >/dev/null 2>&1
    fi
  done
  podman stop -t 25 "$db" >/dev/null
}
trap cleanup EXIT
for i in {1..50}; do
  if podman exec "$db" clickhouse-client -q 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .5
done
podman exec "$db" clickhouse-client -q 'SELECT version()'
engine() {
  podman run --network "container:$db" --rm --pull=never --cpuset-cpus=1-7 --memory="$mem" \
    --ulimit memlock=536870912:536870912 --cap-add=NET_ADMIN --cap-add=NET_RAW \
    --cidfile "$work/$1.cid" -e GFW_SHADOW_RECOVER="$2" -e GFW_SHADOW_TEST=private-container \
    -e GFW_SHADOW_ENGINE="$mode" -e GFW_SHADOW_IPS="$ips" -e GFW_SHADOW_RULES="$rules" "${bind[@]}" \
    -e GFW_SHADOW_PROFILE="$profile" -e GFW_SHADOW_DISK="$disk" \
    -e GFW_AUDIT_LAB=isolated -e GFW_DIRECT_LAB=1 -e GFW_AUDIT_ASYNC=1 \
    -e GFW_PACKET_WAL=segments -e GFW_LAB_QUEUE_MODE=economy \
    -v "$stage:/stage:ro" -v "$work/sync:/sync:rw" -v "$work/wal:/var/lib/gfw-gateway:rw" \
    --entrypoint /bin/bash localhost/gfw-vpp:202nft /stage/shadow-live.sh "$1"
}
if [[ $1 == recovery ]]; then
  engine engine 1 &
  child=$!
  for i in {1..1250}; do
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
podman exec "$db" clickhouse-client -q 'SELECT direction, action, uniqExact(rule), count(), uniqExact(event_id) FROM gfw_traffic_v1 GROUP BY ALL'

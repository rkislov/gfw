#!/bin/bash
# Linux lab image with nft, iproute2, ethtool, Python, Suricata NFQ and VPP.
# No production volumes, devices, network or credentials.
set -euo pipefail
cd "$(dirname "$0")/../../.."
image=${GFW_AUDIT_IMAGE:?Specify the offline Linux image}
dbimage=clickhouse/clickhouse-server:25.8
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
test "$arch" = "$(docker image inspect "$dbimage" --format '{{.Architecture}}')"
lab=$(mktemp -d)
db=
cleanup(){
 if [ -n "$db" ];then docker stop -t 2 "$db" >/dev/null || true;fi
 rm -rf "$lab"
}
trap cleanup EXIT
q=scripts/qualification/dataplane
profile=${GFW_AUDIT_PROFILE:-smoke}
size=${GFW_ACL_SIZE:-}
if [[ "${GFW_LAB_VPP_L7:-0}" == 1 ]]; then
 [[ "${GFW_AF_INLINE:-0}" == 1 && "${GFW_TRACE_PROBES:-0}" == 1 && "$profile" == dns ]] || {
   echo 'VPP L7 requires GFW_AF_INLINE=1 GFW_TRACE_PROBES=1 GFW_AUDIT_PROFILE=dns' >&2
   exit 2
 }
fi
if [[ "${GFW_LAB_AF_IDLE:-0}" == 1 && "${GFW_AF_INLINE:-0}" != 1 ]]; then
 echo 'GFW_LAB_AF_IDLE=1 requires GFW_AF_INLINE=1' >&2
 exit 2
fi
if [[ "${GFW_AF_INLINE:-0}" == 1 ]]; then
 [[ "${GFW_AUDIT_PATHS:-}" == vpp && "$size" == 10000 && "${GFW_MODULE_ACL:-}" == 1 && "${GFW_MULTI_WORKER:-}" == 1 ]] || {
   echo 'AF_PACKET requires GFW_AUDIT_PATHS=vpp GFW_ACL_SIZE=10000 GFW_MODULE_ACL=1 GFW_MULTI_WORKER=1' >&2
   exit 2
 }
fi
case "$size" in
 "") ;;
 2000|5000|10000|20000|50000|100000) test "$profile" != smoke || exit 2 ;;
 *) echo "Use GFW_ACL_SIZE=2000, 5000, 10000, 20000, 50000 or 100000" >&2;exit 2 ;;
esac
limits=(--cpus=3 --memory=1g)
case "$profile" in
 smoke) ;;
 udp|dns)
  cp "${GFW_AUDIT_RULES:?Specify a trusted gzip file of enabled ET Open alert rules}" "$lab/all.rules.gz"
  gzip -t "$lab/all.rules.gz"
  limits=(--cpus=6 --memory=5g)
  ;;
 *) echo "Unknown GFW_AUDIT_PROFILE: $profile" >&2;exit 2 ;;
esac
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$lab/gfw-agent" ./cmd/gfw-agent
if [[ "${GFW_LAB_JOURNAL_RESTART:-0}" == 1 ]]; then
 docker run --rm -i --network none --memory=1g --cap-add=NET_ADMIN --cap-add=NET_RAW \
   -v "$lab:/lab:ro" -e GFW_AUDIT_LAB=isolated -e GFW_AUDIT_CPUS="${GFW_AUDIT_CPUS:?Specify four worker CPUs}" \
   --entrypoint /bin/bash "$image" -s < "$q/journal-start.sh"
fi
if [[ "${GFW_HOT_RECOVERY:-0}" == 1 ]];then
 GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$lab/recover.test" ./internal/agent
fi
cp "$q/ingress-buffer.sh" "$q/handoff.sh" "$q/audit.sh" "$q/audit.py" "$lab"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$lab/audit.test" "./$q"
for path in ${GFW_AUDIT_PATHS:-linux vpp dpdk};do
 echo "path=$path"
 if [ "$path" != linux ];then
   cp "${GFW_VPP_AUDIT_PLUGIN:?Set GFW_VPP_AUDIT_PLUGIN to the built VPP module}" "$lab/gfw_audit_plugin.so"
 fi
 db=$(docker run --network none --sysctl net.ipv4.ip_forward=1 -d --rm "$dbimage")
 for i in {1..50};do
  if docker exec "$db" clickhouse-client -q 'SELECT 1' >/dev/null 2>&1;then break;fi
  sleep .3
 done
 docker exec "$db" clickhouse-client -q 'SELECT version()'
 docker run --rm --network "container:$db" "${limits[@]}" -e GFW_AUDIT_PROFILE="$profile" -e GFW_ACL_SIZE="$size" \
   -e GFW_LAB_VPP_L7="${GFW_LAB_VPP_L7:-0}" -e GFW_AF_INLINE="${GFW_AF_INLINE:-0}" -e GFW_LAB_SOURCE_BUFFER="${GFW_LAB_SOURCE_BUFFER:-0}" -e GFW_LAB_AF_RX="${GFW_LAB_AF_RX:-0}" -e GFW_LAB_DEDICATED_RX="${GFW_LAB_DEDICATED_RX:-0}" \
   -e GFW_LAB_AF_IDLE="${GFW_LAB_AF_IDLE:-0}" --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
   -e GFW_LAB_JOURNAL_SERVICE="${GFW_LAB_JOURNAL_SERVICE:-1}" -e GFW_LIVE_OUTAGE="${GFW_LIVE_OUTAGE:-0}" -e GFW_STREAM_SECONDS="${GFW_STREAM_SECONDS:-0}" -e GFW_STREAM_PPS="${GFW_STREAM_PPS:-256}" \
   -e GFW_AUDIT_QUEUES_PER_CPU="${GFW_AUDIT_QUEUES_PER_CPU:-1}" -e GFW_AUDIT_CPUS="${GFW_AUDIT_CPUS:-}" -e GFW_LAB_QUEUE_MODE="${GFW_LAB_QUEUE_MODE:-}" -e GFW_AUDIT_BACKPRESSURE="${GFW_AUDIT_BACKPRESSURE:-0}" -e GFW_IPS_CPUS="${GFW_IPS_CPUS:-}" -e GFW_IPS_WORKERS="${GFW_IPS_WORKERS:-1}" -e GFW_AUDIT_QUEUE_DEPTH="${GFW_AUDIT_QUEUE_DEPTH:-4096}" -e GFW_PRIVATE_TICKETS="${GFW_PRIVATE_TICKETS:-0}" -e GFW_TRACE_PROBES="${GFW_TRACE_PROBES:-0}" -e GFW_MODULE_ACL="${GFW_MODULE_ACL:-0}" -e GFW_TEST_NATIVE_PORT="${GFW_TEST_NATIVE_PORT:-}" -e GFW_PACKET_WAL="${GFW_PACKET_WAL:-sqlite}" -e GFW_PACKET_MIX="${GFW_PACKET_MIX:-0}" -e GFW_MULTI_WORKER="${GFW_MULTI_WORKER:-0}" -e GFW_HANDOFF_ONLY="${GFW_HANDOFF_ONLY:-0}" -e GFW_AUDIT_LAB=isolated -v "$lab:/lab:ro" \
   --entrypoint /bin/bash "$image" /lab/audit.sh "$path"
 docker stop -t 2 "$db" >/dev/null
 db=
done

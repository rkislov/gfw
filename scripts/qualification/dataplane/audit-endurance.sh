#!/bin/bash
# One uninterrupted stream per path. The sender and ClickHouse share no
# credentials or routes with the host. A failed trial keeps its own log.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?Specify a fresh output directory}
case "${2:-short}" in
 short) duration=30; outage=5 ;;
 15m) duration=900; outage=900 ;;
 60m) duration=3600; outage=3600 ;;
 24h) duration=86400; outage=3600 ;;
 *) echo "Use short, 15m, 60m or 24h" >&2; exit 2 ;;
esac
: "${GFW_AUDIT_IMAGE:?}" "${GFW_AUDIT_RULES:?}" "${GFW_VPP_AUDIT_PLUGIN:?}"
mkdir "$out"
export GFW_AUDIT_PROFILE=udp GFW_MULTI_WORKER=1 GFW_PACKET_WAL=workers
export GFW_TEST_NATIVE_PORT=9000 GFW_TRACE_PROBES=0 GFW_MODULE_ACL=1
export GFW_STREAM_SECONDS=$duration GFW_STREAM_PPS=64 GFW_LIVE_OUTAGE=$outage
export GFW_PACKET_MIX=1 GFW_ACL_SIZE=10000 GFW_HANDOFF_ONLY=0 GFW_HOT_RECOVERY=0
for path in linux vpp dpdk;do
 log="$out/$path.log"
 echo "$log"
 GFW_AUDIT_PATHS=$path bash scripts/qualification/dataplane/audit-compare.sh >"$log" 2>&1
 grep -F "ClickHouse isolated for ${outage}s" "$log"
 grep -F "echoes $((duration*GFW_STREAM_PPS)) elapsed_s" "$log"
 grep -F 'verified Linux deny rules 9996' "$log"
 grep -F 'reconciled ' "$log"
 grep -F 'FORWARD before and after queue' "$log"
 grep -F 'Firewall tuple mismatches' "$log"
 grep -F -- '--- PASS: TestInlineAudit' "$log"
done
printf 'Verified %ss per path with %ss storage outage in %ds\n' "$duration" "$outage" "$SECONDS" |tee "$out/summary.txt"

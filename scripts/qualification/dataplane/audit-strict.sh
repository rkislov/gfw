#!/bin/bash
# New offline containers per scenario. Never overwrite or resume a failed run.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?Specify a fresh output directory}
mode=${2:-short}
case "$mode" in
 virtual) pauses=(60); sizes=(5000 20000);;
 short) pauses=(5); sizes=(10000);;
 full) pauses=(300 900 3600); sizes=(2000 5000 10000 20000 100000);;
 *) echo 'Use virtual, short or full' >&2;exit 2;;
esac
: "${GFW_AUDIT_IMAGE:?}" "${GFW_VPP_AUDIT_PLUGIN:?}" "${GFW_AUDIT_RULES:?}"
mkdir "$out"
q=scripts/qualification/dataplane
unset GFW_HANDOFF_ONLY GFW_AUDIT_CONTINUOUS GFW_AUDIT_COMPRESS_TIME GFW_STREAM_SECONDS GFW_ACL_SIZE GFW_AUDIT_OUTAGE_SECONDS
export GFW_MULTI_WORKER=1 GFW_PACKET_WAL=workers GFW_TEST_NATIVE_PORT=9000
export GFW_TRACE_PROBES=1 GFW_MODULE_ACL=1 GFW_AUDIT_PROFILE=dns
bash "$q/fabric.sh" >"$out/fabric.log" 2>&1
bash "$q/vpp-fence.sh" >"$out/fence.log" 2>&1
for size in "${sizes[@]}";do
 for path in linux vpp dpdk;do
  log="$out/$path$size.log"
  echo "$log"
  GFW_ACL_SIZE="$size" GFW_AUDIT_PATHS="$path" bash "$q/audit-compare.sh" >"$log" 2>&1
  grep -F 'Per-packet path' "$log"
  grep -F 'L7 trigger tickets' "$log"
  grep -F 'DNS coverage' "$log"
  grep -F 'Firewall tuple mismatches' "$log"
  grep -F -- '--- PASS: TestInlineAudit' "$log"
 done
done
python3 -I "$q/report.py" "$out" "${sizes[@]}" |tee "$out/results.md"
if [ "$mode" = virtual ] || [ "$mode" = full ];then
 GFW_AUDIT_CONTINUOUS=1 bash "$q/audit-rate.sh" >"$out/continuous.log" 2>&1
 grep -F 'delivered=' "$out/continuous.log"
fi
for seconds in "${pauses[@]}";do
 log="$out/outage-$seconds.log"
 GFW_AUDIT_OUTAGE_SECONDS="$seconds" GFW_AUDIT_RATE_MATRIX=1 bash "$q/audit-rate.sh" >"$log" 2>&1
 grep -F 'recovered ' "$log"
 grep -F 'verified rows, IDs' "$log"
done
printf 'Completed %s in %ds\n' "$mode" "$SECONDS" | tee "$out/summary.txt"

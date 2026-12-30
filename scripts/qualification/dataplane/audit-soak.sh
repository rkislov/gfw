#!/bin/bash
# Repeat complete, independent runs. Never resume or overwrite a failed run.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?Specify a new output directory}
mkdir "$out"
export GFW_MULTI_WORKER=1 GFW_PACKET_MIX=1
unset GFW_ACL_SIZE GFW_AUDIT_OUTAGE_SECONDS GFW_AUDIT_RATE_MATRIX GFW_AUDIT_COMPRESS_TIME GFW_AUDIT_CONTINUOUS GFW_HANDOFF_ONLY GFW_HOT_RECOVERY GFW_STREAM_SECONDS
q=scripts/qualification/dataplane
start=$SECONDS
i=0
while (( SECONDS - start < 86400 ));do
 i=$((i+1))
 run="$out/round-$i"
 mkdir "$run"
 date -u >"$run/start"
 bash "$q/vpp-fence.sh" >"$run/fence.log" 2>&1
 bash "$q/fabric.sh" >"$run/fabric.log" 2>&1
 GFW_AUDIT_PROFILE=udp GFW_AUDIT_PATHS="linux vpp dpdk" bash "$q/audit-compare.sh" >"$run/main.log" 2>&1
 test "$(grep -c '^Firewall tuple mismatches .*mismatches.* 0}' "$run/main.log")" = 3
 bash "$q/audit-matrix.sh" "$run/acl"
 test "$(grep -l '^Firewall tuple mismatches .*mismatches.* 0}' "$run/acl/"*.log |wc -l)" -eq 12
 bash "$q/audit-rate.sh" >"$run/rate.log" 2>&1
 date -u >"$run/finish"
 printf '%s\t%s\n' "$i" "$((SECONDS-start))" >>"$out/completed.tsv"
done
printf 'Verified %d isolated rounds over %ds\n' "$i" "$((SECONDS-start))" |tee "$out/summary.txt"

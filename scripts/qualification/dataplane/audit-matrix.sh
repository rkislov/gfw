#!/bin/bash
# Keep each run isolated and serial. Publish no report for an incomplete matrix.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?Specify a new output directory}
mkdir "$out"
q=scripts/qualification/dataplane
for size in 2000 10000 50000 100000; do
 for path in linux vpp dpdk; do
  echo "ACL=$size path=$path"
  GFW_ACL_SIZE="$size" GFW_AUDIT_PATHS="$path" GFW_AUDIT_PROFILE=udp \
    bash "$q/audit-compare.sh" >"$out/$path$size.log" 2>&1 || { tail -n 40 "$out/$path$size.log"; exit 1; }
 done
done
python3 -I "$q/report.py" "$out" --udp |tee "$out/results.md"

#!/bin/bash
# New offline containers per scenario. Never overwrite or resume a failed run.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?Specify a fresh output directory}
mode=${2:-short}
case "$mode" in
 virtual) pauses=(300); sizes=(50000);;
 short) pauses=(5); sizes=(10000);;
 release) pauses=(900 3600); sizes=(10000 50000 100000);;
 full) pauses=(300 900 3600); sizes=(2000 5000 10000 20000 50000 100000);;
 *) echo 'Use virtual, short, full or release' >&2;exit 2;;
esac
: "${GFW_AUDIT_IMAGE:?}" "${GFW_VPP_AUDIT_PLUGIN:?}" "${GFW_AUDIT_RULES:?}"
mkdir "$out"
q=scripts/qualification/dataplane
unset GFW_PRIVATE_TICKETS GFW_LIVE_OUTAGE GFW_AUDIT_TARGETS GFW_HOT_RECOVERY GFW_PACKET_MIX GFW_AUDIT_BATCH GFW_AUDIT_RATE_MATRIX GFW_HANDOFF_ONLY GFW_AUDIT_CONTINUOUS GFW_AUDIT_COMPRESS_TIME GFW_STREAM_SECONDS GFW_ACL_SIZE GFW_AUDIT_OUTAGE_SECONDS
export GFW_MULTI_WORKER=1 GFW_PACKET_WAL=workers GFW_TEST_NATIVE_PORT=9000
export GFW_TRACE_PROBES=1 GFW_MODULE_ACL=1 GFW_AUDIT_PROFILE=dns
arch=$(docker image inspect "$GFW_AUDIT_IMAGE" --format '{{.Architecture}}')
guard=$(mktemp -d)
trap 'rm -rf "$guard"' EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$guard/agent.test" ./internal/agent
docker run --network none --cap-add=NET_ADMIN --rm --entrypoint /lab/agent.test \
  -e GFW_TICKET_LAB=isolated -v "$guard:/lab:ro" "$GFW_AUDIT_IMAGE" \
  -test.run '^TestTicketSpaceLinux$' -test.v >"$out/tickets.log" 2>&1
grep -F -- '--- PASS: TestTicketSpaceLinux' "$out/tickets.log"
GFW_AUDIT_PROFILE=smoke GFW_HOT_RECOVERY=1 GFW_HANDOFF_ONLY=1 GFW_AUDIT_PATHS=linux bash "$q/audit-compare.sh" >"$out/restarts.log" 2>&1
grep -Fx '100 atomic filter changes during forwarding' "$out/restarts.log"
grep -Fx '100 policy recoveries during forwarding' "$out/restarts.log"
grep -F 'reloads=3 rows=2400 original=1200 reply=1200 ' "$out/restarts.log"
grep -F -- '--- PASS: TestLiveHandoff' "$out/restarts.log"
if [ -n "${GFW_TICKET_TEST_PLUGIN:-}" ];then
 for path in vpp dpdk;do
  log="$out/links-$path.log"
  GFW_VPP_AUDIT_PLUGIN="$GFW_TICKET_TEST_PLUGIN" GFW_PRIVATE_TICKETS=1 GFW_TRACE_PROBES=0 \
    GFW_AUDIT_PATHS="$path" GFW_AUDIT_PROFILE=smoke bash "$q/audit-compare.sh" >"$log" 2>&1
  grep -F 'Private ID both directions' "$log"
  grep -F 'VPPConflicts:0' "$log"
  grep -F -- '--- PASS: TestInlineAudit' "$log"
 done
fi
bash "$q/fabric.sh" >"$out/fabric.log" 2>&1
bash "$q/vpp-fence.sh" >"$out/fence.log" 2>&1
for size in "${sizes[@]}";do
 for path in linux vpp dpdk;do
  log="$out/$path$size.log"
  echo "$log"
  GFW_LIVE_OUTAGE=5 GFW_ACL_SIZE="$size" GFW_AUDIT_PATHS="$path" bash "$q/audit-compare.sh" >"$log" 2>&1
  grep -F "ClickHouse isolated for 5s" "$log"
  grep -F 'nDPI policy includes' "$log"
  grep -F 'TCP at origin' "$log"
  grep -F 'UDP at origin' "$log"
  grep -F 'FORWARD before and after queue' "$log"
  grep -F 'Per-packet path' "$log"
  grep -F 'L7 trigger tickets' "$log"
  grep -F 'DNS coverage' "$log"
  grep -F 'Firewall tuple mismatches' "$log"
  grep -F -- '--- PASS: TestInlineAudit' "$log"
 done
done
python3 -I "$q/report.py" "$out" "${sizes[@]}" |tee "$out/results.md"
if [ "$mode" != short ];then
 for width in 2048 8192;do
  log="$out/continuous-$width.log"
  GFW_AUDIT_TARGETS=1 GFW_AUDIT_BATCH="$width" GFW_AUDIT_CONTINUOUS=1 bash "$q/audit-rate.sh" >"$log" 2>&1
  grep -F 'delivered=' "$log"
  grep -F 'verified selective repair' "$log"
 done
 # Exercise a separate UDP workload. DNS probes always use 540-byte IPv4 packets.
 for path in linux vpp dpdk;do
  log="$out/mixed-$path.log"
  GFW_PACKET_MIX=1 GFW_ACL_SIZE=2000 GFW_AUDIT_PATHS="$path" GFW_AUDIT_PROFILE=udp bash "$q/audit-compare.sh" >"$log" 2>&1
  grep -F 'IPv4 sizes (64, 128, 512, 1500)' "$log"
  grep -F 'Per-packet path' "$log"
  grep -F -- '--- PASS: TestInlineAudit' "$log"
 done
fi
for seconds in "${pauses[@]}";do
 log="$out/outage-$seconds.log"
 GFW_AUDIT_OUTAGE_SECONDS="$seconds" GFW_AUDIT_RATE_MATRIX=1 bash "$q/audit-rate.sh" >"$log" 2>&1
 grep -F 'recovered ' "$log"
 grep -F 'verified rows, IDs' "$log"
done
if [ "$mode" = release ];then
 bash "$q/audit-soak.sh" "$out/soak"
 # Keep correctness and speed as separate results.
 awk -F'delivered=' '/delivered=/{if ($2+0 >= 500000) ok=1} END{if(!ok){print "500k events/s target missed";exit 1}}' "$out/continuous-8192.log"
fi
printf 'Completed %s in %ds\n' "$mode" "$SECONDS" | tee "$out/summary.txt"

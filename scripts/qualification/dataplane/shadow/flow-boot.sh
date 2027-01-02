#!/bin/bash
# Called only by flow-audit.sh in a disposable, disconnected VPP container.
set -euo pipefail
[[ -f /run/.containerenv && ${GFW_AUDIT_LAB:-} == isolated ]]
umask 077
mkdir -p /run/gfw-fast
cd /run/gfw-fast
cp /tmp/gfwinput/gfw_audit_plugin.so /usr/lib/x86_64-linux-gnu/vpp_plugins/
cp /tmp/gfwinput/smoke/policy-* .
chmod 600 policy-*
sha256sum -c /tmp/gfwinput/smoke/hashes
cat >vpp.conf <<'EOF'
unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
cpu { main-core 1 corelist-workers 2,3 }
buffers { buffers-per-numa 8192 page-size default }
plugins { plugin default { disable } plugin gfw_audit_plugin.so { enable } }
EOF
vpp -c "$PWD/vpp.conf" >vpp.log 2>&1 &
vpid=$!
trap 'kill "$vpid" 2>/dev/null || true; tail -10 vpp.log' EXIT
for i in {1..100}; do test ! -S cli.sock || break; kill -0 "$vpid"; sleep .05; done
ctl() { timeout 85 vppctl -s /run/gfw-fast/cli.sock "$@" | tr -d '\r'; }
ctl show version
# The file reader runs on the main thread, with no input ports. Keep the
# idle pollers on one CPU in both variants for a fair comparison on 8 vCPU.
workers=0
for t in /proc/"$vpid"/task/*; do
  case $(<"$t/comm") in
    vpp_wk_0|vpp_wk_1)
      taskset -pc 2 "${t##*/}" >/dev/null
      grep -Eq '^Cpus_allowed_list:[[:space:]]+2$' "$t/status"
      workers=$((workers+1))
      ;;
  esac
done
echo "GFW file pollers=$workers cpu=2"
[[ $workers == 2 ]]
ctl create loopback interface
ctl create loopback interface
ctl gfw audit loop0 loop1
ctl gfw policy wan
ctl gfw policy lan
ctl gfw l7-load | grep '^GFW L7 '
ctl gfw shadow-load
ctl gfw native-index tls host uri |tee loaded
for i in dns tls host uri;do
 grep -Fxq "GFW loaded image $i $(sha256sum policy-$i|cut -d' ' -f1)" loaded
done
wal=/var/lib/gfw-vpp-wal
if [[ ${GFW_LAB_WAL_DISK:-0} == 1 ]]; then
  [[ $(stat -c '%u:%a' "$wal") == 0:700 && -z $(ls -A "$wal") ]]
  awk '$5=="/var/lib/gfw-vpp-wal" && / - ext4 / {ok=1} END{exit !ok}' /proc/self/mountinfo
  (( $(stat -f -c %a "$wal") * $(stat -f -c %S "$wal") >= 7*1024*1024*1024 ))
  touch volume-wal
  echo 'GFW WAL mount=ext4'
else
  mkdir -m 700 "$wal"
fi
touch native-format pack-wal bounded-wal measure-wal
if [[ ${GFW_LAB_WAL_ZSTD:-0} == 1 ]]; then touch zstd-wal; fi
if [[ ${GFW_LAB_WAL_REUSE:-0} == 1 ]]; then touch reuse-wire-wal; fi
if [[ ${GFW_LAB_WAL_JOIN:-0} == 1 ]]; then touch join-wal; fi
if [[ ${GFW_LAB_WAL_JOIN:-0} == small ]]; then touch join-small-wal; fi
if [[ ${GFW_LAB_WAL_JOIN:-0} == adjacent ]]; then touch join-adjacent-wal; fi
if [[ ${GFW_LAB_WAL_COALESCE:-0} == 1 ]]; then touch coalesce-wal; fi
if [[ ${GFW_LAB_WAL_JOIN:-0} == adjacent-read ]]; then touch join-adjacent-wal read-pair-wal; fi
if [[ ${GFW_LAB_WAL_PAIR:-0} == 1 ]]; then touch pair-wal; fi
if [[ ${GFW_LAB_WAL_PIPELINE:-0} == 2 ]]; then touch pipeline-wal; fi
if [[ ${GFW_LAB_WAL_PIPELINE:-0} == 4 ]]; then touch pipeline4-wal; fi
if [[ ${GFW_LAB_WAL_OVERLAP:-0} == 1 ]]; then touch overlap-wal; fi
if [[ ${GFW_LAB_WAL_LARGE:-0} == 1 ]]; then touch large-pressure-wal; fi
expected=2
if [[ ${GFW_LAB_WAL_QUAD:-0} == 1 ]]; then
  touch quad-wal
  expected=4
fi
printf '%032d' 238 >wal-run
capacity=524288
if [[ ${GFW_LAB_WAL_GIB:-0} == 1 ]]; then
  capacity=4194304
  ctl gfw wal-async huge backlog "$capacity" | grep '^GFW WAL async'
  ctl show gfw wal memory | grep -Fx 'GFW WAL HugeTLB=1083392 KiB'
  grep -Eq '^HugetlbPages:[[:space:]]+1083392 kB$' /proc/"$vpid"/status
else
  ctl gfw wal-async backlog "$capacity" | grep '^GFW WAL async'
fi
if [[ ${GFW_LAB_DB_SPREAD:-0} == 1 ]]; then
  placement=${GFW_LAB_DB_PLACEMENT:-}
  case "$placement" in
    ""|shared|priority) cpus=4,5,7; mask=4-5,7 ;;
    helper) cpus=3; mask=3 ;;
    elastic) cpus=3,4,5,7; mask=3-5,7 ;;
    *) exit 2 ;;
  esac
  if [[ $placement == priority ]]; then
    weight=$(</sys/fs/cgroup/cpu.weight)
    [[ $weight =~ ^[0-9]+$ && $weight -gt 100 && $weight -le 10000 ]]
    echo "GFW file vpp_weight=$weight"
  fi
  # The encoder helper can also hash a single block with overlap enabled.
  # Use only the lab's existing CPU set. Never include the management CPU.
  senders=0
  declare -a sender_task
  sample_senders() {
    local task ns delay slices
    for task in "${sender_task[@]}"; do
      [[ $(awk '/^Cpus_allowed_list:/{print $2}' "$task/status") == "$mask" ]]
      read -r ns delay slices <"$task/schedstat"
      echo "GFW file sender $1 ${task##*/} $ns $delay $slices"
    done
  }
  for t in /proc/"$vpid"/task/*; do
    case $(<"$t/comm") in
      gfw-insert-[0-3])
        taskset -pc "$cpus" "${t##*/}" >/dev/null
        [[ $(awk '/^Cpus_allowed_list:/{print $2}' "$t/status") == "$mask" ]]
        sender_task+=("$t")
        senders=$((senders+1))
        ;;
    esac
  done
  [[ $senders == "$expected" ]]
  echo "GFW file senders=$senders cpus=$cpus"
  if [[ -n $placement ]]; then sample_senders begin; fi
fi
passes=${GFW_FILE_PASSES:-1}
[[ $passes =~ ^([1-9]|[12][0-9]|3[0-2])$ ]]
rc=0
ctl gfw test-flow-replay "$GFW_FILE_MBPS" "$passes" | tee replay.log || rc=$?
if grep -q '^GFW replay saturated ' replay.log; then
  # The VPP CLI returns an error on saturation. Only this fully drained
  # prefix may be exported for diagnosis. Keep the final status nonzero.
  [[ $(grep -c '^GFW rejected prefix=' replay.log) == 1 ]]
  grep -Eq "^GFW replay saturated capacity=$capacity accepted=[0-9]+ acked=[0-9]+$" replay.log
  rc=42
  blocks=$(sed -n 's/^GFW replay prepare .* blocks=\([0-9][0-9]*\) .*/\1/p' replay.log)
else
  [[ $rc == 0 ]]
  grep -q '^GFW replay rows=' replay.log
  blocks=$(sed -n 's/^GFW replay rows=.* blocks=\([0-9][0-9]*\) .*/\1/p' replay.log)
fi
if [[ -n ${GFW_LAB_DB_PLACEMENT:-} ]]; then sample_senders drain; fi
ctl show gfw native-index | tee after.log
grep -q 'tcp_errors=0 ' after.log
if [[ $rc == 0 ]]; then
  grep -q 'GFW Flowbits .* alerts=[1-9][0-9]* deferred=0 incomplete=0' after.log
else
  # The source may stop before the first matching response.
  grep -q 'GFW Flowbits .* alerts=[0-9][0-9]* deferred=0 incomplete=0' after.log
fi
ctl show gfw wal stats
ctl show gfw wal timing
[[ $blocks =~ ^[1-9][0-9]*$ && $blocks -le 65536 ]]
for ((start=0; start<blocks; start+=128)); do
  ctl show gfw wal timeline "$start"
done
find /var/lib/gfw-vpp-wal -mindepth 1 | grep . && exit 1
if [[ $rc == 42 ]]; then exit 42; fi
echo "GFW VPP smoke verified"

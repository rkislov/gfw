#!/bin/bash
# Disconnected two-port check. Run from a private stage containing the
# synthetic policy bundle and PCAPs produced by mix-packets.py.
set -euo pipefail
trap 'echo "failed at line $LINENO" >&2' ERR
umask 077
[[ ${GFW_AUDIT_LAB:-} == isolated ]]
profile=${2:-}
duration=${3:-}
layout=${4:-split}
case "$layout" in
  shared) cores="main-core 1 corelist-workers 2,3";;
  split) cores="main-core 3 corelist-workers 1,2";;
  *) exit 2;;
esac
[[ $duration =~ ^[1-9][0-9]?$ ]]
case "$profile" in
  exp) pps=320710; cycle=1600;;
  imix) pps=334374; cycle=768;;
  trex) pps=327368; cycle=768;;
  emix) pps=202265; cycle=320;;
  *) exit 2;;
esac
n=$(( (pps*duration+cycle/2)/cycle*cycle ))
if [[ ${1:-} == inner ]]; then
  [[ -f /run/.containerenv ]]
  mkdir -p /run/gfw-fast; cd /run/gfw-fast;cp /tmp/gfwinput/journal-stop.so /usr/lib/x86_64-linux-gnu/vpp_plugins/gfw_audit_plugin.so
  cp /tmp/gfwinput/smoke/policy-* .
  for name in wan lan;do cp /tmp/gfwinput/mix-$name policy-$name;done
  chmod 600 policy-*
  mkdir -m 700 /var/lib/gfw-vpp-wal
  cat >vpp.conf <<EOF
  unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
  cpu { $cores }
  buffers { buffers-per-numa 8192 page-size default }
  plugins { plugin default { disable } plugin gfw_audit_plugin.so { enable } }
EOF
  bash /tmp/gfwinput/deploy/vpp/run-journal.sh "$PWD/vpp.conf" "$PWD/cli.sock" >vpp.log 2>&1 &
  vpid=$!

  for i in {1..100}; do test ! -S cli.sock || break; kill -0 "$vpid"; sleep .05; done
  ctl() { timeout 30 vppctl -s /run/gfw-fast/cli.sock "$@" | tr -d '\r'; }
  ctl show version
  for i in 0 1;do ctl create packet-generator interface pg$i;ctl set int state pg$i up;done
  ctl set interface l2 xconnect pg0 pg1
  ctl set interface l2 xconnect pg1 pg0
  ctl gfw audit pg0 pg1
  ctl gfw policy wan
  ctl gfw policy lan
  ctl gfw l7-load
  ctl gfw shadow-load >/dev/null
  ctl gfw native-index tls host uri >/dev/null
  ctl gfw return-only lan
  ctl gfw wal-async revision 252
  ctl show gfw wal journal
  ctl show gfw wal queue
  child=$(cat /proc/"$vpid"/task/"$vpid"/children)
  child=${child%% *}
  grep -Eq '^HugetlbPages:[[:space:]]+1083392 kB$' /proc/"$child"/status
  if ctl gfw journal shutdown pid 0 | grep -q '^GFW shutdown';then exit 1;fi
  kill -0 "$child"
  stream() {
    ctl "packet-generator new { name $1 worker 1 interface pg$2 node ethernet-input pcap /tmp/gfwinput/$3.pcap limit $4 rate $5 }"
  }
  stream warm 1 warm 64 10000
  stream d0 1 deny0 2048 100000
  stream d1 0 deny1 2048 100000
  ctl packet-generator enable
  sleep .5
  ctl show packet-generator
  ctl show gfw wal direct | grep -E '^GFW direct rows=4160 lan=2048 denied=4096 .* lost=0 '
  for x in warm d0 d1; do ctl packet-generator delete "$x"; done
  ctl clear interfaces
  ctl clear runtime
  ctl clear errors
  stream fwd 1 "$profile-0" "$n" "$pps"
  stream rev 0 "$profile-1" "$n" "$pps"
  echo "$profile duration=$duration n=$n pps=$pps layout=$layout"
  ctl packet-generator enable
  sleep "$duration"
  for i in {1..600};do
    status=$(ctl show packet-generator)
    [[ $(awk -v n="$n" '($1=="fwd" || $1=="rev") && $2=="No" && $3==n{c++} END{print c+0}' <<<"$status") == 2 ]] && break
    sleep .05
  done
  echo "$status"
  [[ $status != *Yes* ]]
  ctl show gfw wal direct | grep -E "^GFW direct rows=$((4160+2*n)) .* denied=4096 .* lost=0 "
  ctl show interface
  ctl show runtime >runtime
  grep -E 'pg[01]-tx|pg-input|gfw-' runtime || true
  ctl show errors | head -20
  start=$(date +%s%N)
  kill -TERM "$vpid"
  wait "$vpid"
  echo "stop_ms=$((($(date +%s%N)-start)/1000000))"
  grep '^GFW shutdown' vpp.log
  awk -v n="$n" '/^pg[01]-tx / && $4==n{c++} END{exit c!=2}' runtime
  [[ -z $(ls -A /var/lib/gfw-vpp-wal) ]]
  exit 0
fi
[[ $1 == run && $EUID == 0 && -s smoke/hashes && -s journal-stop.so && -s warm.pcap ]]
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus=4,5 docker.io/clickhouse/clickhouse-server:25.8)
vpp=
cleanup() {
  if [[ -n $vpp ]];then podman rm -f "$vpp" >/dev/null;fi
  podman stop --ignore -t 10 "$db" >/dev/null
}
trap cleanup EXIT
sql() { podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100};do if sql 'SELECT 1' >/dev/null 2>&1;then break;fi;sleep .3;done
sql "$(<deploy/vpp/journal.sql)"
vpp=$(podman run -d --network "container:$db" --pull=never --cap-add=IPC_LOCK --memory=2g --cpuset-cpus=1-7 \
  -e GFW_AUDIT_LAB=isolated -v "$PWD:/tmp/gfwinput:ro" --entrypoint bash localhost/gfw-vpp:202nft /tmp/gfwinput/mix-check.sh inner "$profile" "$duration" "$layout")
status=$(timeout $((duration+90)) podman wait "$vpp") || status=timeout
podman logs "$vpp"
[[ $status == 0 ]]
table=gfw_vpp_packets_v1
total=$((4160+2*n))
proof=$(sql "SELECT count(),groupBitmap(seq),min(seq),max(seq),uniqExact(boot),countIf(revision!=252),
 countIf(seq<=4160 AND action=1 AND proto=6 AND dport BETWEEN 2000 AND 4047 AND
   rule=concat(if(direction=0,'wan','lan'),toString(dport-2000))),
 uniqExactIf(rule,seq<=4160 AND action=1),
 countIf(seq<=4160 AND action=0 AND direction=0 AND proto=17 AND rule='mixudp' AND dport=5001),
 countIf(seq>4160 AND action=0 AND proto=17 AND rule='mixudp' AND
  if(direction=0,dport=5001 AND sport BETWEEN 15000 AND 15063,
                  sport=5001 AND dport BETWEEN 15000 AND 15063)) FROM $table")
echo "SQL $proof"
sql "SELECT direction,count(),max(at_ms)-min(at_ms)+1 AS ms, sum(bytes+38)*8/ms/1000 AS mbps,
 1000*count()/ms AS pps,uniqExact(tuple(sport,dport)) FROM $table WHERE seq>4160 GROUP BY direction ORDER BY direction"
# Only compare complete UTC seconds between the partial first/last buckets.
sql "SELECT 'seconds',direction,count(),min(rate),avg(rate),max(rate),max(sec)-min(sec)+1
 FROM (SELECT direction,intDiv(at_ms,1000) AS sec,sum(bytes+38)*8/1000000 AS rate
 FROM $table WHERE seq>4160 GROUP BY direction,sec)
 WHERE sec > (SELECT intDiv(min(at_ms),1000) FROM $table WHERE seq>4160)
 AND sec < (SELECT intDiv(max(at_ms),1000) FROM $table WHERE seq>4160)
 GROUP BY direction ORDER BY direction"
[[ $proof == "$(printf '%s\t' "$total" "$total" 1 "$total" 1 0 4096 4096 64)$((2*n))" ]]
case "$profile" in
  imix) sizes="64 570 1518"; weights="7 4 1";;
  trex) sizes="64 594 1518"; weights="7 4 1";;
  exp) sizes="64 594 1518"; weights="58 33 9";;
  emix) sizes="64 128 256 1024 1518"; weights="1 1 1 1 1";;
esac
hist=$(sql "SELECT direction,bytes+18 as len,count() FROM $table WHERE seq>4160 GROUP BY ALL ORDER BY direction,len")
echo "$hist"
awk -v sizes="$sizes" -v weights="$weights" -v n="$n" '
  BEGIN {k=split(sizes,a);split(weights,w);for(i=1;i<=k;i++) sum+=w[i]}
  {i=(NR-1)%k+1;if ($1!=int((NR-1)/k) || $2!=a[i] || $3*sum!=w[i]*n) exit 1}
  END {if(NR!=2*k) exit 1}' <<<"$hist"
echo "verified $profile $total"

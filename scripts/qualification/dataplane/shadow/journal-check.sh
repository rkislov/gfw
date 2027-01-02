#!/bin/bash
# Disconnected two-port check. Run from a private stage containing the
# synthetic policy bundle and PCAPs produced by journal-packets.py.
set -euo pipefail
trap 'echo "failed at line $LINENO" >&2' ERR
umask 077
[[ ${GFW_AUDIT_LAB:-} == isolated ]]
if [[ ${1:-} == inner ]]; then
  [[ -f /run/.containerenv ]]
  mkdir -p /run/gfw-fast; cd /run/gfw-fast;cp /tmp/gfwinput/journal-stop.so /usr/lib/x86_64-linux-gnu/vpp_plugins/gfw_audit_plugin.so
  cp /tmp/gfwinput/smoke/policy-* .
  chmod 600 policy-*
  mkdir -m 700 /var/lib/gfw-vpp-wal
  cat >vpp.conf <<'EOF'
  unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
  cpu { main-core 1 corelist-workers 2,3 }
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
  ctl packet-generator capture pg0 pcap /tmp/from0.pcap count 1
  ctl packet-generator capture pg1 pcap /tmp/from1.pcap count 1
  ctl 'packet-generator new { name fwd worker 1 interface pg1 node ethernet-input pcap /tmp/gfwinput/fwd.pcap limit 2 }'
  ctl packet-generator enable-stream fwd
  sleep .7
  ctl show packet-generator
  ctl show gfw wal queue
  ctl 'packet-generator new { name rev worker 1 interface pg0 node ethernet-input pcap /tmp/gfwinput/rev.pcap limit 3 }'
  ctl packet-generator enable-stream rev
  sleep .7
  for i in 0 1;do
    [[ $(stat -c '%s' "/tmp/from$i.pcap") == 100 ]]
  done
  ctl show gfw wal direct | grep -E '^GFW direct rows=5 lan=3 denied=3 durable=5 confirmed=0 .* lost=0 '
  kill -TERM "$vpid"
  for i in {1..100}; do
    grep -q 'ports=down state=waiting' vpp.log && break
    sleep .1
  done
  grep 'ports=down state=waiting' vpp.log
  ctl show interface | grep -E 'pg[01] +[0-9]+ +down' >down
  [[ $(wc -l < down) == 2 ]]
  kill -0 "$child"
  touch waiting
  wait "$vpid" || { grep '^GFW ' vpp.log; exit 1; }
  grep -E 'ports=down state=ready received=5 durable=5 confirmed=5 flight=0 lost=0 fence=0' vpp.log
  [[ -z $(ls -A /var/lib/gfw-vpp-wal) ]]
  exit 0
fi
[[ $EUID == 0 && -s smoke/hashes && -s journal-stop.so && -s fwd.pcap && -s rev.pcap ]]
db=$(podman run -d --rm --network none --pull=never --memory=2g --cpuset-cpus=4,5 docker.io/clickhouse/clickhouse-server:25.8)
vpp=
cleanup() {
  if [[ -n $vpp ]];then podman rm -f "$vpp" >/dev/null;fi
  podman stop --ignore -t 10 "$db" >/dev/null
}
trap cleanup EXIT
sql() { podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100};do if sql 'SELECT 1' >/dev/null 2>&1;then break;fi;sleep .3;done
# Hold the destination table back until the supervisor is draining.
vpp=$(podman run -d --network "container:$db" --pull=never --cap-add=IPC_LOCK --memory=2g --cpuset-cpus=1-7 \
  -e GFW_AUDIT_LAB=isolated -v "$PWD:/tmp/gfwinput:ro" --entrypoint bash localhost/gfw-vpp:202nft /tmp/gfwinput/journal-check.sh inner)
logs() { podman logs "$vpp" 2>&1 | grep -E '^GFW (direct|shutdown|queue|waiting)|error|failed|line [0-9]+:' || true; }
for i in {1..100};do
  if podman exec "$vpp" test -e /run/gfw-fast/waiting;then break;fi
  if [[ $(podman inspect -f '{{.State.Running}}' "$vpp") != true ]];then logs;exit 1;fi
  sleep .15
done
podman exec "$vpp" test -e /run/gfw-fast/waiting || { logs;exit 1; }
sql "$(<deploy/vpp/journal.sql)"
status=$(timeout 30 podman wait "$vpp") || { logs;exit 1; }
logs
[[ $status == 0 ]]
rows=$(sql "SELECT count(),uniqExact(boot),uniqExact(seq),countIf(revision=252 AND proto=6 AND (
  (seq=1 AND direction=0 AND rule='wanweb' AND action=0 AND dport=443) OR
  (seq=2 AND direction=0 AND rule='wan0' AND action=1 AND dport=2000) OR
  (seq=3 AND direction=1 AND rule='lanweb' AND action=0 AND dport=15000) OR
  (seq=4 AND direction=1 AND rule='@state' AND action=1 AND dport=15001) OR
  (seq=5 AND direction=1 AND rule='lan0' AND action=1 AND dport=2000)))
  FROM gfw_vpp_packets_v1")
echo "SQL total/boots/unique/matched $rows"
[[ "$rows" == $'5\t1\t5\t5' ]]

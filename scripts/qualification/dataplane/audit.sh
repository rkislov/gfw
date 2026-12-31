#!/bin/bash
# Offline-only proof of concept. VPP connects each client to one Linux
# interface. There is deliberately no xconnect between the two clients.
set -euo pipefail
test "${GFW_AUDIT_LAB:-}" = isolated && test "$$" = 1 || exit 2
test ! -e /run/gfw-agent
test -z "$(ip -4 route)"
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
export LC_ALL=C
case "$1" in
 linux) ;;
 vpp|dpdk) ip netns add fabric ;;
 *) exit 2 ;;
esac
for side in lan wan;do
 net=192.0.2
 if [ "$side" = wan ];then net=198.51.100;fi
 ip netns add "$side"
 if [ "$1" = linux ];then
  ip link add "${side}0" type veth peer name eth0 netns "$side"
 else
  ip -n fabric link add "${side}p" type veth peer name eth0 netns "$side"
  ip link add "${side}0" type veth peer name "${side}f" netns fabric
  ip -n fabric link set "${side}p" up promisc on
  ip -n fabric link set "${side}f" up promisc on
 fi
 if [ "${GFW_PRIVATE_TICKETS:-0}" = 1 ] && [ "$1" != linux ];then
  suffix=01; if [ "$side" = lan ];then suffix=02;fi
  ip link set "${side}0" address "02:fe:00:00:00:$suffix"
 fi
 ip -n "$side" link set eth0 up
 ip netns exec "$side" ethtool -K eth0 tx off >/dev/null
 ethtool -K "${side}0" tx off >/dev/null
 ip -n "$side" addr add "$net.2/24" dev eth0
 ip -n "$side" route add default via "$net.1"
 ip addr add "$net.1/24" dev "${side}0"
 ip link set "${side}0" up
 # The measured burst starts at the first IPv4 datagram. Avoid filling
 # the kernel's unresolved-neighbour queue while VPP learns the peers.
 mac=$(ip -n "$side" -o link show eth0 |awk '{for(i=1;i<NF;i++) if($i=="link/ether")print $(i+1)}')
 ip neigh replace "$net.2" lladdr "$mac" nud permanent dev "${side}0"
 if [ "$side" = wan ] && [ "${GFW_ACL_SIZE:-0}" -ge 10000 ];then
  ip neigh replace "$net.3" lladdr "$mac" nud permanent dev wan0
 fi
done
if [ "${GFW_ACL_SIZE:-0}" -ge 10000 ];then ip -n wan addr add 198.51.100.3/32 dev eth0;fi
export GFW_PATH="$1"
if [ "$1" = linux ];then
 nft -f - <<'NFT'
table inet fault_lab {
 counter attempts {}
 counter passed {}
 chain check {
  type filter hook forward priority -5; policy accept;
  udp dport 9999 counter name attempts queue to 43150
 }
 chain verify {
  type filter hook forward priority 0; policy accept;
  udp dport 9999 counter name passed drop
 }
}
NFT
 send_probe(){ ip netns exec lan python3 -I -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"probe",("198.51.100.2",9999))'; }
 wait_ready(){ for i in {1..1800};do [ ! -f "/tmp/$1" ] || return 0;kill -0 "$worker"; sleep .05;done;return 1; }
 GFW_PHASE=fill /lab/audit.test -test.run '^TestAuditRecovery$' -test.v & worker=$!
 wait_ready fill
 send_probe
 wait_ready rejected
 kill -KILL "$worker"
 wait "$worker" || test $? = 137
 send_probe
 nft list counter inet fault_lab passed |grep 'packets 0 '
 python3 -I -c 'import urllib.request;urllib.request.urlopen("http://127.0.0.1:8123/",b"CREATE DATABASE recovery").read()'
 GFW_PHASE=replay /lab/audit.test -test.run '^TestAuditRecovery$' -test.v & worker=$!
 wait_ready replay
 send_probe
 wait "$worker"
 nft list counter inet fault_lab attempts |grep 'packets 3 '
 nft list counter inet fault_lab passed |grep 'packets 1 '
 python3 -I -c 'import urllib.request; assert urllib.request.urlopen("http://127.0.0.1:8123/",b"SELECT count(),uniqExact(event_id) FROM recovery.gfw_traffic_v1").read().split()==[b"20000",b"20000"]'
 GFW_PHASE=ownership /lab/audit.test -test.run '^TestCollectorOwnership$' -test.v & worker=$!
 wait_ready ownership
 for i in {1..16}; do send_probe; done
 touch /tmp/probes-sent
 wait "$worker"
 nft list counter inet fault_lab passed |grep 'packets 17 '
 nft delete table inet fault_lab
 python3 -I -c 'import urllib.request;urllib.request.urlopen("http://127.0.0.1:8123/",b"CREATE DATABASE handoff").read()'
 bash /lab/handoff.sh
 if [ "${GFW_HANDOFF_ONLY:-}" = 1 ];then exit 0;fi
fi
/lab/audit.test -test.timeout 25h -test.run '^TestInlineAudit$' -test.v >/tmp/collector.log 2>&1 & collector=$!
dump_failure(){
 if [ -S /tmp/audit.sock ];then
  for task in /proc/"$vpp"/task/*;do
   [ -r "$task/comm" ] || continue
   printf '%s wait=%s\n' "$(cat "$task/comm")" "$(cat "$task/wchan")"
  done
  for query in "show errors" "show interface" "show memif" "show buffers";do
   timeout 3 vppctl -s /tmp/audit.sock "$query" || true
  done
 fi
 for side in lan wan;do ip netns exec "$side" nft list table inet audit_source || true;done
 ip -s link show lan0 || true
 tail -30 /tmp/vpp.log 2>/dev/null || true
 ip -s link show wan0 || true
 ip -s neigh show dev wan0 || true
 nft list chain inet gfw sdwan_learn || true
 nft list table inet gfw |grep -A6 "set sdwan_" || true
 grep "sdwan" /tmp/lab.nft || true
 nft list table inet gfw_ips || true
 ip -n wan -s link show eth0 || true
 ip -n lan -s link show eth0 || true
 grep -Ei 'drop|reject|blocked' /tmp/ips/stats.log|tail -10 || true
 python3 -I - <<'PYTHON' || true
import urllib.request
for q in ("SELECT kind,direction,action,count(),uniqExact(event_id) FROM gfw_traffic_v1 GROUP BY kind,direction,action", "SELECT sport,kind,direction,count() FROM gfw_traffic_v1 WHERE sport=(SELECT argMax(sport,at_ms) FROM gfw_traffic_v1 WHERE kind='packet' AND direction='original') GROUP BY sport,kind,direction"):
    print(urllib.request.urlopen("http://127.0.0.1:8123/", q.encode(),timeout=3).read().decode())
PYTHON
 cat /proc/net/netfilter/nfnetlink_queue || true
 tail -n 4 /tmp/ips/fast.log || true
}
trap 'if [ "$?" -ne 0 ];then dump_failure;fi; cat /tmp/collector.log; tail -n 6 /tmp/ioc.log /tmp/ips.log /tmp/ioc/fast.log 2>/dev/null || true' EXIT
for i in {1..300};do [ ! -s /tmp/ready ] || break;kill -0 "$collector";sleep .05;done
if [ "$1" != linux ];then
cp /lab/gfw_audit_plugin.so "$(dirname "$(find /usr/lib -name acl_plugin.so -print -quit)")/gfw_audit_plugin.so"
ip netns exec fabric vpp -c /tmp/audit.conf >/tmp/vpp.log 2>&1 & vpp=$!
ctl(){ vppctl -s /tmp/audit.sock "$@"; }
for i in {1..100};do [ ! -S /tmp/audit.sock ] || break;sleep .05;done
test -S /tmp/audit.sock || { tail /tmp/vpp.log;exit 1; }
while read -r -a command; do
 result=$(ctl "${command[@]}")
 if [ -n "$result" ]; then echo "$result";fi
 if [ "${command[*]}" = "gfw packet-buffers" ];then
   test "$(echo "$result"|tr -d '\r')" = "GFW AF_PACKET buffers ready"
 elif [ "${command[*]}" = "gfw packet-idle on" ];then
   test "$(echo "$result"|tr -d '\r')" = "GFW AF_PACKET idle on"
   touch /tmp/packet-idle-enabled
 elif [ "${command[0]}" = gfw ];then
   test "$(echo "$result"|tr -d '\r')" = "GFW audit enabled"
   touch /tmp/attached
 fi
done </tmp/vpp.cli
test -f /tmp/attached
if [ "${GFW_LAB_AF_IDLE:-0}" = 1 ];then test -f /tmp/packet-idle-enabled;fi
if [ "${GFW_PRIVATE_TICKETS:-0}" = 1 ];then
 ctl gfw test-tickets fixed-veth | tr -d '\r' | grep -Fx "GFW private tickets"
fi
if [ "$1" = dpdk ];then
 # A connected memif socket does not mean the DPDK PMD has carrier yet.
 for i in {1..100};do
  ready=$(ctl show hardware-interfaces |awk '/^Ethernet[0-3] +[0-9]+ +up / {n++} END{print n+0}')
  [ "$ready" != 4 ] || break
  sleep .1
 done
 test "$ready" = 4 || { ctl show hardware-interfaces; exit 1; }
 ctl show memif |tee /tmp/rings
 awk '/ring-size / {n++; if ($0 !~ /ring-size 16384 /) bad++} END {exit (n<8 || bad)}' /tmp/rings
fi
if [ "${GFW_MULTI_WORKER:-0}" = 1 ]; then
 ctl show threads | tee /tmp/threads
 grep -q 'vpp_wk_1' /tmp/threads
fi
ctl show interface rx-placement | tee /tmp/rx-placement
ctl show mode
echo 'VPP startup counters'
ctl show errors

fi
read -r queue filequeue workers </tmp/ready
ips_args=()
ioc_args=()
for ((i=0;i<workers;i++)); do
 ips_args+=(-q "$((queue+i))")
 ioc_args+=(-q "$((filequeue+i))")
done
echo 'drop udp any any -> any 9002 (msg:"GFW audit marker"; content:"audit-deny"; sid:1002001; rev:1;)' >/tmp/test.rules
mkdir /tmp/ips /tmp/ioc
opts=()
if [ -f /lab/all.rules.gz ];then
 gzip -dc /lab/all.rules.gz >/tmp/et.rules
 total=$(grep -c '^alert ' /tmp/et.rules)
 test "$total" -gt 0
 echo "ET Open alerts: $total"
 for name in test local;do cat /tmp/et.rules >>"/tmp/$name.rules"; done
 opts=(--set threading.detect-thread-ratio=0.25)
fi
if ((workers>1)) || [[ -n "${GFW_IPS_CPUS:-}" ]];then opts+=(--runmode workers --set max-pending-packets=4096);fi
if [[ -n "${GFW_IPS_CPUS:-}" ]];then
 ips_args+=(--include /tmp/ips-cpu.yaml)
 ioc_args+=(--include /tmp/ioc-cpu.yaml)
fi
cd /tmp
suricata "${opts[@]}" -c /etc/suricata/suricata.yaml "${ioc_args[@]}" -S /tmp/local.rules -l /tmp/ioc >/tmp/ioc.log 2>&1 & ioc=$!
for i in {1..1800};do grep -qw "$filequeue" /proc/net/netfilter/nfnetlink_queue && break;kill -0 "$ioc";sleep .05;done
grep -qw "$filequeue" /proc/net/netfilter/nfnetlink_queue
suricata "${opts[@]}" -c /etc/suricata/suricata.yaml "${ips_args[@]}" -S /tmp/test.rules -l /tmp/ips >/tmp/ips.log 2>&1 & ips=$!
for i in {1..1800};do grep -qw "$queue" /proc/net/netfilter/nfnetlink_queue && break;kill -0 "$ips";sleep .05;done
grep -qw "$queue" /proc/net/netfilter/nfnetlink_queue
if [ -f /lab/all.rules.gz ];then
 for log in /tmp/ips/suricata.log /tmp/ioc/suricata.log;do
  for n in {1..1200};do grep -qi 'engine started' "$log" "${log%/suricata.log}.log" && break; sleep .1;done
  grep -qi 'engine started' "$log" "${log%/suricata.log}.log"
  grep -E " $((total+1)) rules successfully loaded, 0 rules failed, 0( rules skipped)?$" "$log"
 done
fi
for ((i=0;i<workers;i++));do
 for base in "$queue" "$filequeue";do
  awk -v q="$((base+i))" '$1==q{seen=1} END{exit !seen}' /proc/net/netfilter/nfnetlink_queue
 done
done
if [[ -n "${GFW_IPS_CPUS:-}" ]];then
 for pid in "$ips" "$ioc"; do
  awk '/^Name:/{name=$2} /^Cpus_allowed_list:/ && name ~ /^W-NFQ/{print "worker",name,"cpu",$2}' /proc/"$pid"/task/*/status
 done
 GFW_LAB_IPS_PID="$ips" GFW_LAB_IOC_PID="$ioc" /lab/audit.test -test.run '^TestWorkerAffinity$' -test.v
fi
ip route add 198.51.100.0/24 dev wan0 table 125
ip rule add pref 125 fwmark "$(cat /tmp/sdwan.mark)" table 125
nft -f /tmp/lab.nft
if [[ "${GFW_LAB_SOURCE_BUFFER:-0}" == 1 ]]; then source /lab/ingress-buffer.sh;fi
if [ -n "${GFW_ACL_SIZE:-}" ];then
 # A set at the receiver observes exactly which ports actually arrived,
 # without ICMP responses or userspace capture buffer loss.
 ip netns exec wan nft -f - <<'SINK'
table inet sink {
 set seen { type ipv4_addr . inet_service; flags dynamic; size 65536; }
 chain measure { type filter hook input priority -10; policy accept;
   udp dport 10000-59999 add @seen { ip daddr . udp dport } counter drop
 }
}
SINK
 if [ "$1" != linux ];then
  if [ "$GFW_MODULE_ACL" = 1 ];then
   mkdir -p /run/gfw-fast
   extra=0
   if [ "${GFW_LAB_VPP_L7:-0}" = 1 ];then extra=1;fi
   for side in wan lan;do
    cp /tmp/policy-$side /run/gfw-fast/
    total=4; if [ "$side" = wan ]; then total=$((GFW_ACL_SIZE+3));fi
    total=$((total+extra))
    ctl gfw policy "$side" | tr -d '\r' | grep -Fx "GFW policy $side $total"
   done
   ctl show gfw audit images | tr -d '\r' | grep -Fx "GFW images wan $(sha256sum /tmp/policy-wan | cut -d' ' -f1) lan $(sha256sum /tmp/policy-lan | cut -d' ' -f1)"
   ctl show gfw audit | tr -d '\r' | grep -Fx "GFW audit wan $((GFW_ACL_SIZE+3+extra)) lan $((4+extra))"
   if [ "$extra" = 1 ];then
    cp /tmp/policy-l7 /run/gfw-fast/
    signature="GFW L7 $(sha256sum /tmp/policy-l7 | cut -d' ' -f1)"
    ctl gfw l7-load | tr -d '\r' | grep -Fx "$signature"
    ctl show gfw l7 | tr -d '\r' | grep -Fx "$signature"
   fi
  else
  index=0
  for side in wan lan;do
   result=$(ctl exec /tmp/$side.acl | tr -d '\r')
   test -z "$result" || test "$result" = "ACL index:$index" || { echo "$result" |head -c300;exit 1; }
   total=4; if [ "$side" = wan ];then total=$((GFW_ACL_SIZE+3));fi
   ctl show acl-plugin acl index "$index" >/tmp/$side.dump
   grep -F "acl-index $index count $total " /tmp/$side.dump
   test "$(cat /tmp/$side.attach)" = "set acl-plugin interface host-${side}f input acl $index"
   test -z "$(ctl exec /tmp/$side.attach | tr -d '\r')"
   index=1
  done
  ctl show acl-plugin interface |tee /tmp/bindings
  for i in 0 1;do grep -F "input acl(s): $i" /tmp/bindings >/dev/null;done
  fi
 fi
fi
if [ "$1" != linux ];then
 while read -r -a command;do ctl "${command[@]}";done </tmp/activate.cli
 ctl clear errors
 ctl clear interfaces
fi
# Count probes at each origin before a packet can be lost on the way
# to Linux FORWARD. No retries or filtering on the sending side.
if [ -n "${GFW_ACL_SIZE:-}" ];then
 for side in lan wan;do
  ip netns exec "$side" nft -f - <<'NFT'
table inet audit_source {
 chain sent {
  type filter hook output priority filter; policy accept;
  meta nfproto ipv4 meta l4proto udp counter comment "udp"
 }
}
NFT
  # The TCP sender's OUTPUT hook can see a single large GSO buffer.
  # Count wire segments on the peer veth before either forwarding engine.
  ns=()
  dev=${side}0
  if [ "$1" != linux ];then ns=(ip netns exec fabric);dev=${side}p;fi
  "${ns[@]}" ethtool -K "$dev" gro off >/dev/null
  "${ns[@]}" nft -f - <<NFT
table netdev witness_$side {
 chain link {
  type filter hook ingress device "$dev" priority -500; policy accept;
  ip daddr 198.51.100.2 tcp dport {8080,8443} counter comment "client"
  ip saddr 198.51.100.2 tcp sport {8080,8443} counter comment "server"
 }
}
NFT
 done
fi
if [ "$1" = linux ];then
 # A closed management port returns one RST. It must not depend on NFQUEUE.
 ip netns exec lan python3 -I -c 'import socket,errno; s=socket.socket();s.settimeout(2);assert s.connect_ex(("192.0.2.1",8443))==errno.ECONNREFUSED'
fi
ip netns exec wan python3 -I -u /lab/audit.py server & server=$!
for i in {1..50};do [ ! -f /tmp/listening ] || break;sleep .05;done
ip netns exec lan python3 -I -u /lab/audit.py client
wait "$server"
if [ "${GFW_LAB_VPP_L7:-0}" = 1 ];then
 python3 -I -u /lab/audit.py native
 ctl show gfw l7 waits | tr -d '\r' | grep -Ex 'GFW L7 waits [0-9]+ timeouts 0'
fi
if [ "$1" != linux ];then
 kill -0 "$vpp"
 echo 'VPP workload counters'
 ctl show errors |tee /tmp/vpp.errors
 if grep -Eq '^[[:space:]]*[1-9][0-9]*[[:space:]].*(no free tx slots|tx sendto|tx ring overrun|tx frame not ready|GFW audit unavailable|GFW L7 failure)' /tmp/vpp.errors;then
  echo 'VPP delivery or audit error' >&2
  exit 1
 fi
 ctl show interface |tee /tmp/vpp.work
 if [ -n "${GFW_ACL_SIZE:-}" ];then
  ! grep -Eq '(tx-error|rx-error) +[1-9]' /tmp/vpp.work || exit 1
 elif grep -Eq '(drops|tx-error|rx-error) +[1-9]' /tmp/vpp.work;then exit 1; fi
fi
if [ -n "${GFW_ACL_SIZE:-}" ];then
 expected=$((GFW_ACL_SIZE-1-(GFW_ACL_SIZE-1)/32))
 if [ "$1" = linux ];then
  denied=$(nft list chain inet audit_acl denied |awk '/counter packets/{print $3}')
 else
  if [ "$GFW_MODULE_ACL" = 1 ];then
   denied=$(awk '/GFW policy deny/{n+=$1}END{print n+0}' /tmp/vpp.errors)
  else
  denied=$(awk '/ACL deny packets/{n+=$1}END{print n+0}' /tmp/vpp.errors)
  test "$(awk '/drops +[0-9]/{n+=$NF}END{print n+0}' /tmp/vpp.work)" = "$expected"
  fi
 fi
 echo "ACL drops $denied expected $expected"
 test "$denied" = "$expected"
fi
# Close both traffic sources before draining the collector. A blocked HTTP
# response can otherwise keep retransmitting after the measurement window.
ip -n lan link set eth0 down
ip -n wan link set eth0 down
if [ "${GFW_LAB_AF_IDLE:-0}" = 1 ];then
 # Compare idle CPU after a real burst, when cumulative counters are nonzero.
 # CPU quotas and guest scheduling differ. Report measurements, never treat
 # them as a replacement for the independent traffic checks below.
 for mode in on off off on;do
  ctl gfw packet-idle "$mode" | tr -d '\r' | grep -Fx "GFW AF_PACKET idle $mode"
  python3 -I - "$vpp" "$mode" <<'PYTHON'
import os, sys, time
from pathlib import Path
def ticks():
    fields = Path("/proc", sys.argv[1], "stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])
time.sleep(.4)
start, before = time.monotonic(), ticks()
time.sleep(3)
cores = (ticks() - before) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - start)
print("VPP idle", sys.argv[2], "CPU", round(cores, 3))
PYTHON
 done
fi
kill -0 "$ips"
if [[ "${GFW_LAB_SOURCE_BUFFER:-0}" == 1 ]];then
 for side in lan wan;do
  ip netns exec "$side" tc -s qdisc show dev eth0 | tee "/tmp/$side.stats"
  grep -q '(dropped 0,' "/tmp/$side.stats"
 done
fi


grep -q '1002001' /tmp/ips/fast.log
sleep 1
grep -q '3980003' /tmp/ioc/fast.log
touch /tmp/done
# Still collect the independent sender/receiver proof on a failed
# reconciliation. Neither verifier can override a failure of the other.
collector_result=0
wait "$collector" || collector_result=$?
python3 -I -u /lab/audit.py verify
exit "$collector_result"

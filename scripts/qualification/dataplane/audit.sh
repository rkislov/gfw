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
 ip -n "$side" link set eth0 up
 ip netns exec "$side" ethtool -K eth0 tx off >/dev/null
 ethtool -K "${side}0" tx off >/dev/null
 ip -n "$side" addr add "$net.2/24" dev eth0
 ip -n "$side" route add default via "$net.1"
 ip addr add "$net.1/24" dev "${side}0"
 ip link set "${side}0" up
done
export GFW_PATH="$1"
/lab/audit.test -test.run '^TestInlineAudit$' -test.v >/tmp/collector.log 2>&1 & collector=$!
trap 'cat /tmp/collector.log; tail -n 6 /tmp/ioc.log /tmp/ips.log /tmp/ioc/fast.log 2>/dev/null || true' EXIT
for i in {1..300};do [ ! -s /tmp/ready ] || break;kill -0 "$collector";sleep .05;done
if [ "$1" != linux ];then
ip netns exec fabric vpp -c /tmp/audit.conf >/tmp/vpp.log 2>&1 & vpp=$!
ctl(){ vppctl -s /tmp/audit.sock "$@"; }
for i in {1..100};do [ ! -S /tmp/audit.sock ] || break;sleep .05;done
test -S /tmp/audit.sock || { tail /tmp/vpp.log;exit 1; }
while read -r -a command; do
 result=$(ctl "${command[@]}")
 if [ -n "$result" ]; then echo "$result";fi
done </tmp/vpp.cli
if [ "$1" = dpdk ];then sleep 2;ctl show memif |grep 'flags';fi
ctl show mode
fi
read -r queue filequeue </tmp/ready
echo 'drop udp any any -> any 9002 (msg:"GFW audit marker"; content:"audit-deny"; sid:1002001; rev:1;)' >/tmp/test.rules
mkdir /tmp/ips /tmp/ioc
cd /tmp
suricata -c /etc/suricata/suricata.yaml -q "$filequeue" -S /tmp/local.rules -l /tmp/ioc >/tmp/ioc.log 2>&1 & ioc=$!
for i in {1..200};do grep -qw "$filequeue" /proc/net/netfilter/nfnetlink_queue && break;kill -0 "$ioc";sleep .05;done
grep -qw "$filequeue" /proc/net/netfilter/nfnetlink_queue
suricata -c /etc/suricata/suricata.yaml -q "$queue" -S /tmp/test.rules -l /tmp/ips >/tmp/ips.log 2>&1 & ips=$!
for i in {1..200};do grep -qw "$queue" /proc/net/netfilter/nfnetlink_queue && break;kill -0 "$ips";sleep .05;done
grep -qw "$queue" /proc/net/netfilter/nfnetlink_queue
nft -f /tmp/lab.nft
ip netns exec wan python3 -I -u /lab/audit.py server & server=$!
for i in {1..50};do [ ! -f /tmp/listening ] || break;sleep .05;done
ip netns exec lan python3 -I -u /lab/audit.py client
wait "$server"
# Close both traffic sources before draining the collector. A blocked HTTP
# response can otherwise keep retransmitting after the measurement window.
ip -n lan link set eth0 down
ip -n wan link set eth0 down
kill -0 "$ips"
if [ "$1" != linux ];then
 kill -0 "$vpp"
 ctl show interface
fi

grep -q '1002001' /tmp/ips/fast.log
sleep 1
grep -q '3980003' /tmp/ioc/fast.log
touch /tmp/done
wait "$collector"
python3 -I -u /lab/audit.py verify

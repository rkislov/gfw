#!/bin/sh
# Exercise GFW generated conntrackd configs on an isolated LAN. Keep one TCP
# stream open. Verify the backup kernel state before the client sends again.
set -eu
if [ "$#" = 0 ];then
 lab=$(mktemp -d)
 trap 'rm -rf "$lab"' EXIT
 GFW_CONNECTION_LAB="$lab" go test -count=1 -run '^TestHAConnectionLab$' ./internal/netconfig
 cp "$0" "$lab/run"
 docker run --rm --network none --sysctl net.ipv4.ip_forward=1 --cap-add NET_ADMIN --cap-add SYS_ADMIN -v "$lab:/lab:ro" "${GFW_HA_IMAGE:-gfw-l7-80}" sh /lab/run test
 exit
fi
test -f /.dockerenv && test "$1" = test || exit 1
ip link add sw type bridge
ip link set sw up
for n in a b client server; do
 ip netns add "$n"
 ip link add name "v$n" type veth peer name eth0 netns "$n"
 ip link set dev "v$n" master sw
 ip link set dev "v$n" up
 ip -n "$n" link set eth0 up
 ip -n "$n" link set lo up
done
ip -n client addr add 192.0.2.20/24 dev eth0
ip -n server addr add 198.51.100.20/24 dev eth0
ip -n client route add default via 192.0.2.3
ip -n server route add default via 192.0.2.3 dev eth0 onlink
for n in a b; do
 x=1;[ "$n" = a ]||x=2
 ip -n "$n" addr add "192.0.2.$x/24" dev eth0
 ip -n "$n" route add 198.51.100.0/24 dev eth0
 test "$(ip netns exec "$n" sysctl -n net.ipv4.ip_forward)" = 1
 ip netns exec "$n" nft -f - <<'NFT'
table inet test {
 chain fw {
 type filter hook forward priority 0; policy drop;
 ct state established,related accept
 tcp flags syn ct state new accept
 }
}
NFT
 mkdir -p "/run/$n"
 sed "s@/run/gfw-net/@/run/$n/@g" "/lab/${n}conntrackd.conf" >"/run/$n/conntrackd.conf"
 sed "s@/run/gfw-net/@/run/$n/@g" "/lab/${n}vrrp.conf" >"/run/$n/vrrp.conf"
 ip netns exec "$n" conntrackd -C "/run/$n/conntrackd.conf" >/tmp/ct-"$n" 2>&1 &
 ip netns exec "$n" keepalived -n -l -P -f "/run/$n/vrrp.conf" -p "/run/$n/main.pid" -r "/run/$n/vrrp.pid" >/tmp/vrrp-"$n" 2>&1 &
done
trap 'cat /tmp/ct-* /tmp/vrrp-* |tail -35' EXIT
sleep 6
ip -n a -4 addr show eth0|grep 192.0.2.3/
ip netns exec server python3 -u -c 'import socket
s=socket.socket();s.bind(("198.51.100.20",8080));s.listen()
c,_=s.accept()
for _ in range(2):c.sendall(c.recv(32))' &
sleep 1
ip netns exec client python3 -u -c 'import socket,time,os
s=socket.create_connection(("198.51.100.20",8080),10)
for msg in [b"primary",b"after failover"]:
 s.sendall(msg);assert s.recv(32)==msg;print(msg)
 if msg==b"primary":
  for _ in range(150):
   if os.path.exists("/tmp/resume"):break
   time.sleep(.1)
  else:raise TimeoutError("no standby conntrack entry")' &
pid=$!
sleep 3
ip netns exec b conntrackd -C /run/b/conntrackd.conf -e |grep 'ESTABLISHED.*dport=8080'
ip netns exec a ip link set eth0 down
sleep 5
ip -n b -4 addr show eth0|grep 192.0.2.3/
ip netns exec b conntrack -L |grep 'ESTABLISHED.*dport=8080'
touch /tmp/resume
wait "$pid"
trap - EXIT

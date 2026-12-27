#!/bin/sh
# The two providers serve identical destinations. Verify which receives the SYN.
set -eu
if [ "$#" = 0 ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    GFW_ROUTE_TEST_FILE="$tmp/select.nft" go test -count=1 ./internal/policy -run GatewayCompile
    cp "$0" "$tmp/lab.sh"
    docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
        --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0 -v "$tmp:/lab:ro" "${GFW_FRR_IMAGE:-gfw-frr74}" sh /lab/lab.sh lab
    exit
fi
test -f /.dockerenv && test "$1" = lab || exit 1
for side in lan0 wan0 wan1;do
    case "$side" in lan0) n=1;; wan0) n=2;; wan1) n=3;; esac
    ip netns add "$side"
    ip link add "$side" type veth peer name eth0 netns "$side"
    ip addr add 10.1.$n.1/24 dev "$side"
    ip link set "$side" up
    ip -n "$side" link set lo up
    ip -n "$side" addr add 10.1.$n.2/24 dev eth0
    ip -n "$side" link set eth0 up
    ip -n "$side" route add default via 10.1.$n.1
    if [ "$side" != lan0 ];then
        ip -n "$side" addr add 192.0.2.3/32 dev lo
        ip -n "$side" addr add 203.0.113.3/32 dev lo
        ip netns exec "$side" python3 -c '
import socket,sys
s=socket.socket()
s.bind(("",443))
s.listen()
while True:
 c,_=s.accept()
 c.sendall(sys.argv[1].encode())
 c.close()
' "$side" &
    fi
done
ip route add default via 10.1.2.2
ip route add default via 10.1.3.2 table 42208 proto 242
mark=$(awk '/meta mark set/ { print $(NF-1) }' /lab/select.nft)
ip rule add pref 32000 lookup main suppress_prefixlength 0
ip rule add pref 32018 fwmark "$mark" table 42208
nft -f /lab/select.nft
ip netns exec lan0 python3 -c '
import socket
for dst,expected in [("203.0.113.3","wan1"),("192.0.2.3","wan0")]:
 with socket.create_connection((dst,443),3) as c:
  actual=c.recv(10).decode()
  print(dst,actual)
  assert actual==expected
'

#!/bin/sh
# Use an isolated Docker network. No production interfaces or host networking.
set -eu
image=${GFW_VRRP_IMAGE:?provide a Linux image with keepalived and iproute2}
dir=$(mktemp -d)
net=gfw-ha-$$
cleanup(){
 for id in ${nodes:-};do docker logs "$id" 2>&1 | tail -10;docker rm -f "$id" >/dev/null;done
 docker network rm "$net" >/dev/null
 rm -rf "$dir"
}
GFW_VRRP_LAB_DIR="$dir" go test -count=1 -run '^TestVRRPLab$' ./internal/netconfig
docker network create --internal --subnet=172.30.239.0/24 "$net" >/dev/null
trap cleanup EXIT
nodes=""
for x in a b;do
 ip=2;[ "$x" = a ] || ip=3
 id=$(docker run -d --cap-add=NET_ADMIN --network "$net" --ip "172.30.239.$ip" --name "$net-$x" -v "$dir/$x.conf:/etc/keepalived/keepalived.conf:ro" "$image" sh -ec 'keepalived -t -f /etc/keepalived/keepalived.conf && exec keepalived -n -l -P')
 nodes="$nodes $id"
done
check(){
 addr=$(docker exec "$net-$1" ip -o -4 addr show dev eth0)
 if echo "$addr"|grep -q '172.30.239.254/32';then actual=active;else actual=standby;fi
 echo "$1 $actual"
 test "$actual" = "$2"
}
sleep 7
check a active
check b standby
docker stop "$net-a" >/dev/null
sleep 5
check b active
docker start "$net-a" >/dev/null
sleep 7
check a active
check b standby

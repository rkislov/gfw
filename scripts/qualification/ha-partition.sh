#!/bin/sh
# Two VRRP gateways and an independent TLS witness inside an offline container.
set -eu
if [ "$#" = 0 ]; then
 d=$(mktemp -d)
 trap 'rm -rf "$d"' EXIT
 image=${GFW_HA_IMAGE:-gfw-l7-80}
 GFW_CONNECTION_LAB="$d" GFW_WITNESS_LAB=1 go test -count=1 -run '^TestHAConnectionLab$' ./internal/netconfig
 GOOS=linux GOARCH=$(docker image inspect "$image" --format '{{.Architecture}}') CGO_ENABLED=0 go build -o "$d/agent" ./cmd/gfw-agent
 "${OPENSSL:-openssl}" req -new -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=lab -addext subjectAltName=IP:192.0.2.10 -keyout "$d/key" -out "$d/cert" 2>/dev/null
 cp "$0" "$d/run"
 docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN -v "$d:/lab:ro" "$image" sh /lab/run test
 exit
fi
test "$1" = test && test -f /.dockerenv && test "$(ip -o link show up|wc -l)" = 1 || exit 1
cp /lab/agent /usr/sbin/gfw-agent
chmod 755 /usr/sbin/gfw-agent
ip link add sw type bridge
ip link set sw up
ip addr add 192.0.2.10/24 dev sw
a=$(python3 -c 'import secrets;print(secrets.token_hex(24))')
b=$(python3 -c 'import secrets;print(secrets.token_hex(24))')
GFW_NODE_A=$a GFW_NODE_B=$b /usr/sbin/gfw-agent ha-witness :9443 /lab/cert /lab/key &
w=$!
trap 'tail -n 20 /tmp/log-a /tmp/log-b' EXIT
for n in a b; do
 ip netns add "$n"
 ip link add "v$n" type veth peer name eth0 netns "$n"
 ip link set "v$n" master sw
 ip link set "v$n" up
 ip -n "$n" link set eth0 up
 ip -n "$n" link set lo up
 addr=1;token=$a
 if [ "$n" = b ];then addr=2;token=$b;fi
 ip -n "$n" addr add "192.0.2.$addr/24" dev eth0
 mkdir -p "/etc/netns/$n/gfw" /etc/gfw
 echo "https://192.0.2.10:9443/lease $token" >"/etc/netns/$n/gfw/ha-lease"
 chmod 600 "/etc/netns/$n/gfw/ha-lease"
 # conntrack transfer is tested separately by ha-state.sh.
 sed '/notify_master/d' "/lab/${n}vrrp.conf" >"/run/$n.conf"
done
start(){
 SSL_CERT_FILE=/lab/cert ip netns exec "$1" keepalived -n -l -P -f "/run/$1.conf" -p "/run/$1.pid" -r "/run/$1-child.pid" >"/tmp/log-$1" 2>&1 &
}
owner(){
 active=
 for node in a b;do
   if ip -n "$node" addr show dev eth0 | grep -q 'inet 192.0.2.3/';then active="$active$node";fi
 done
 test "$active" != ab || { echo "Duplicate VIP";exit 1; }
}
wait_for(){
 for i in $(seq 1 36);do
  owner
  if [ "$active" = "$1" ];then echo "VIP holder ${active:-none}";return;fi
  sleep 1
 done
 echo "Expected $1, got $active";exit 1
}
start a
wait_for a
start b
ip link set va type bridge_slave isolated on
ip link set vb type bridge_slave isolated on
for i in $(seq 1 9);do owner;test "$active" = a;sleep 1;done
echo "Peer partition without duplicate VIP"
ip link set va down
wait_for b
ip link set va up
ip link set va type bridge_slave isolated off
ip link set vb type bridge_slave isolated off
sleep 5
owner;test "$active" = b
ip link set vb down
wait_for a
kill "$w"
wait_for ""
trap - EXIT

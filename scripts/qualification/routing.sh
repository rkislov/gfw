#!/bin/sh
# Run only in a disposable container with no external network.
set -eu
if [ "$#" = 0 ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    GFW_FRR_LAB_DIR="$tmp" go test -count=1 ./internal/routing
    cp deploy/gfw-frr "$tmp/helper"
    cp "$0" "$tmp/lab.sh"
    docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
        -v "$tmp:/lab:ro" "${GFW_FRR_IMAGE:-gfw-frr74}" sh /lab/lab.sh lab
    exit
fi
test -f /.dockerenv && test "$1" = lab || exit 1
for side in left right; do
    ip netns add "$side"
    ip -n "$side" link set lo up
done
for dev in eth0 eth1; do
    ip link add "$dev" netns left type veth peer name "$dev" netns right
done
launch() {
    side=$1
    ip -n "$side" link add lan type dummy
    ip -n "$side" addr add "$2"/24 dev lan
    ip -n "$side" addr add "198.51.100.$3/30" dev eth0
    ip -n "$side" addr add "10.1.1.$3/30" dev eth1
    ip -n "$side" addr add "2001:db8::$3/64" dev eth0 nodad
    ip -n "$side" addr add "2001:db8:3::$3/64" dev eth1 nodad
    ip -n "$side" addr add "2001:db8:$3::1/64" dev lan nodad
    for dev in eth0 eth1 lan; do ip -n "$side" link set "$dev" up; done
    ip netns exec "$side" unshare -m --propagation private sh -ec '
        mount -t tmpfs tmpfs /run
        mkdir -p /run/frr /run/conf /etc/frr/gfw
        cd /run/conf
        cp /lab/$1.conf frr.conf
        echo vtysh_enable=yes >daemons
        for n in bgpd ospfd ospf6d bfdd;do printf "%s=yes\n%s_options=\"-A 127.0.0.1 -P 0\"\n" "$n" "$n" >> daemons;done
        echo "service integrated-vtysh-config" >vtysh.conf
        chgrp frr *;chmod 640 *
        mount --bind /run/conf /etc/frr/gfw
        mount -o remount,bind,ro /etc/frr/gfw
        exec /lab/helper "" ""
    ' sh "$side" >"/tmp/$side.log" 2>&1 &
    pid=$!
}
launch left 192.0.2.1 1
left=$pid
launch right 203.0.113.1 2
right=$pid
vty() { nsenter -t "$1" -m -n setpriv --no-new-privs --bounding-set=-dac_override,-dac_read_search --groups=frr,frrvty /usr/bin/vtysh --config_dir /run/conf --vty_socket /run/frr/gfw -c "$2"; }
trap 'cat /tmp/*.log; ip -n left route; ip -n left -6 route; vty "$left" "show ipv6 ospf6 neighbor"; vty "$left" "show bgp summary"; vty "$left" "show ip ospf neighbor"' EXIT
for i in $(seq 1 45);do
    sleep 1
    if ip -n left route show 203.0.113.0/24 | grep -q 'proto bgp' && vty "$left" "show ip ospf neighbor" | grep -q Full &&
       ip -n left -6 route show 2001:db8:2::/64 | grep -q 'proto bgp' && vty "$left" "show ipv6 ospf6 neighbor" | grep -q Full;then break;fi
done
ip -n left route show 203.0.113.0/24 | grep 'proto bgp'
ip -n right route show 192.0.2.0/24 | grep 'proto bgp'
vty "$left" "show ip ospf neighbor" | grep Full
ip -n left -6 route show 2001:db8:2::/64 | grep 'proto bgp'
ip -n right -6 route show 2001:db8:1::/64 | grep 'proto bgp'
vty "$left" "show ipv6 ospf6 neighbor" | grep Full
vty "$left" "show bfd peers" | grep -i "status: up"
vty "$left" "show bgp summary json" | grep -Ei 'pfxRcd|pfxSnt|Established'
ip -n right link set eth0 down
sleep 5
test -z "$(ip -n left route show 203.0.113.0/24)"
vty "$left" "show ip ospf neighbor" | grep Full
test -z "$(ip -n left -6 route show 2001:db8:2::/64)"
vty "$left" "show ipv6 ospf6 neighbor" | grep Full
trap - EXIT
echo 'BGP import/export, OSPF, BFD and withdrawal OK'

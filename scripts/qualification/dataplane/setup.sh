#!/bin/sh
# Fresh, disposable guest only. Do not remove any pre-existing links.
set -eu
[ "${GFW_FAST_LAB:-}" = 1 ] || exit 2
command -v ethtool >/dev/null
for n in gfw-left gfw-right gfw-fast;do
    test ! -e /run/netns/$n
done
for n in gfw-left gfw-right gfw-fast;do
    ip netns add "$n"
    ip -n "$n" link set lo up
done
for i in 0 1;do
    n=gfw-left
    sub=192.0.2
    if [ "$i" = 1 ];then n=gfw-right;sub=198.51.100;fi
    ip -n gfw-fast link add fast$i numrxqueues 1 numtxqueues 1 type veth peer name client$i numrxqueues 1 numtxqueues 1 netns "$n"
    ip -n gfw-fast link set fast$i up
    ip -n "$n" link set client$i up
    # VPP receives raw frames. Complete transport checksums on each test client.
    ip netns exec "$n" ethtool -K client$i tx off >/dev/null
    ip -n "$n" addr add $sub.2/24 dev client$i
    ip -n "$n" route add default via $sub.1
done
ip -n gfw-fast link add fastmon type veth peer name fastids
ip -n gfw-fast link set fastmon up
ip -n gfw-fast link set fastids up
touch /run/gfw-fast-lab

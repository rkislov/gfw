#!/bin/sh
set -eu
[ "${GFW_FAST_LAB:-}" = 1 ] && test -f /run/gfw-fast-lab || exit 2
test ! -e /run/gfw-fast/active
agent=${1:-/usr/sbin/gfw-agent}
profile=$(dirname "$0")/profile.json
tmp=$(mktemp -d)
cleanup(){
    if [ -n "${pid:-}" ];then kill -TERM "$pid" || true;wait "$pid" || true;fi
    rm -rf "$tmp"
}
trap cleanup EXIT
for engine in linux af-packet af-xdp;do
    echo "$engine"
    if [ "$engine" = linux ];then
        ip -n gfw-fast addr add 192.0.2.1/24 dev fast0
        ip -n gfw-fast addr add 198.51.100.1/24 dev fast1
    else
        sed "s/af-xdp/$engine/;s/\"mirror\": true/\"mirror\": false/" "$profile" >"$tmp/test.json"
        "$agent" dataplane run "$tmp/test.json" 30 >"$tmp/vpp.log" 2>&1 & pid=$!
        for i in $(seq 1 50);do [ ! -e /run/gfw-fast/trial ] || break; sleep .2;done
        test -s /run/gfw-fast/trial || { tail "$tmp/vpp.log";exit 1; }
    fi
    for ns in gfw-left gfw-right;do ip -n "$ns" neigh flush all >/dev/null;done
    ip netns exec gfw-left ping -c 3 -i .2 -W 1 198.51.100.2 >/dev/null
    ip netns exec gfw-left ping -n -q -c 500 -i .004 -W 1 198.51.100.2
    if [ "$engine" = linux ];then
        ip -n gfw-fast addr del 192.0.2.1/24 dev fast0
        ip -n gfw-fast addr del 198.51.100.1/24 dev fast1
    else
        "$agent" dataplane stop "$(cat /run/gfw-fast/trial)"
        wait "$pid"
        pid=
    fi
done

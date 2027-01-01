#!/usr/bin/env bash
# Standalone VPP only. Never enter the gateway's network namespace or use its CLI.
set -euo pipefail
[[ ${GFW_AUDIT_LAB:-} == isolated && $# == 1 && $1 =~ ^[0-9]+$ ]] || {
    echo 'Usage: GFW_AUDIT_LAB=isolated bash lcp-test.sh CPU' >&2
    exit 2
}
timeout 60 podman run --rm --pull=never --network=none --cpuset-cpus="$1" \
    --pids-limit=64 --memory=768m --cap-add=NET_ADMIN \
    --device=/dev/net/tun --device=/dev/vhost-net --entrypoint bash -i \
    localhost/gfw-vpp:202nft -seu -- "$1" <<'LAB'
set -o pipefail
[[ $(ls /sys/class/net) == lo && -z $(ip route list) ]]
cd /tmp
cat > startup <<EOF
unix { nodaemon cli-listen /tmp/cli.sock log /tmp/log }
cpu { main-core $1 }
memory { main-heap-size 128M }
buffers { buffers-per-numa 4096 page-size 4K }
statseg { size 16M }
plugins {
  plugin default { disable }
  plugin tap_plugin.so { enable }
  plugin linux_cp_plugin.so { enable }
  plugin linux_nl_plugin.so { enable }
}
EOF
vpp -c startup >output 2>&1 &
vpid=$!
trap 'if [ $? != 0 ]; then tail -16 output; fi; kill "$vpid" 2>/dev/null || true; wait "$vpid" || true' EXIT
ctl() { timeout 3 vppctl -s /tmp/cli.sock "$@" | tr -d '\r'; }
for n in {1..50}; do
    [[ -S /tmp/cli.sock ]] && break
    kill -0 "$vpid"
    sleep .1
done
# CLI errors may return status zero. Check the actual state after netlink delivery.
expect() {
    local pattern=$1 result
    shift
    for n in {1..30}; do
        result=$(ctl "$@")
        if grep -Fq -- "$pattern" <<<"$result"; then return 0; fi
        sleep .1
    done
    printf 'Missing %s in %s\n%s\n' "$pattern" "$*" "$result" >&2
    exit 1
}
ctl show version
ctl create loopback interface
ctl set interface state loop0 up
ctl lcp create loop0 host-if testlan
expect ' testlan ' show lcp
ip link set testlan up
ip addr add 192.0.2.1/24 dev testlan
ip -6 addr add 2001:db8:1::1/64 nodad dev testlan
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 nud permanent dev testlan
ip route add 198.51.100.0/24 via 192.0.2.2 dev testlan
ip -6 route add 2001:db8:2::/64 via 2001:db8:1::2 dev testlan
expect 'L3 192.0.2.1/24' show interface address
expect 'L3 2001:db8:1::1/64' show interface address
expect '02:00:00:00:00:02 loop0' show ip neighbors
expect '192.0.2.2 loop0' show ip fib 198.51.100.0/24
expect '2001:db8:1::2 loop0' show ip6 fib 2001:db8:2::/64
ip route replace 198.51.100.0/24 via 192.0.2.3 dev testlan
expect '192.0.2.3 loop0' show ip fib 198.51.100.0/24
[[ $(ctl show ip fib 198.51.100.0/24) != *'192.0.2.2 loop0'* ]]
echo 'Linux -> VPP: address, neighbor, IPv4/IPv6 routes, next-hop replacement OK'

# Probe VyOS integration separately. Never infer support from the CLI exit status.
probe=$(ctl lcp param route-no-paths on)
ip link add kn0 type veth peer name kn1
ip link set kn0 up
ip link set kn1 up
ip addr add 198.18.11.1/24 dev kn0
ip route add 203.0.113.0/24 via 198.18.11.2 dev kn0
ip route del 198.51.100.0/24
ip -6 route del 2001:db8:2::/64
expect '0.0.0.0/0 fib:' show ip fib 198.51.100.0/24
expect '::/0 fib:' show ip6 fib 2001:db8:2::/64
echo 'Linux -> VPP: IPv4/IPv6 withdrawal OK'
ip route show 203.0.113.0/24 | grep -F 'via 198.18.11.2 dev kn0'
echo "VyOS route-no-paths probe: ${probe:-no diagnostic}"
fib=$(ctl show ip fib 203.0.113.0/24)
if grep -Fq '203.0.113.0/24 fib:' <<<"$fib"; then
    echo 'Unpaired Linux route present. Return traffic still needs verification.'
elif grep -Fq '0.0.0.0/0 fib:' <<<"$fib" && grep -Fq 'dpo-drop' <<<"$fib"; then
    echo 'Unpaired Linux route absent. Default drop. Mixed forwarding unqualified.'
else
    echo "Unexpected lookup: $fib" >&2
    exit 1
fi
ctl lcp lcp-sync on
expect 'lcp lcp-sync on' show lcp
ctl set interface ip address loop0 198.18.12.1/24
ip -4 addr show dev testlan | grep -F '198.18.12.1/24'
echo 'VPP -> Linux: address OK'
LAB

# Sourced only by the isolated PID 1 after the empty-network checks.
# "lan" and "wan" are names used by the direct verifier for client/server.
routed_prepare() {
    [[ $$ == 1 && $GFW_AUDIT_LAB == isolated && $GFW_DIRECT_LAB == 1 &&
       $native == 1 && $GFW_LAB_SHARE == local && $GFW_LAB_REMOTE == 0 &&
       -z $xsk && -z $RATES && $tx_worker == off && $(ls /sys/class/net) == lo ]]
    [[ $(cat /proc/sys/net/ipv4/ip_forward) == 0 ]]
    local ns i port
    for ns in lan vpn wan; do ip netns add "$ns"; done
    for ns in vpn wan; do
        if [[ $ns == vpn ]]; then port=lanp; i=1; else port=wanp; i=2; fi
        ip link add "$port" type veth peer name eth0 netns "$ns"
        ip link set "$port" addrgenmode none
        ip -n "$ns" link set eth0 addrgenmode none
        ethtool -K "$port" gro off gso off tso off >/dev/null
        ip netns exec "$ns" ethtool -K eth0 tx off gro off gso off tso off >/dev/null
        ip link set "$port" promisc on up
        ip -n "$ns" link set eth0 address "02:00:00:00:0$i:02" up
    done
    ip -n vpn addr add 192.0.2.2/30 dev eth0
    ip -n vpn neigh replace 192.0.2.1 lladdr 02:00:00:00:01:01 nud permanent dev eth0
    ip -n vpn route add 10.2.0.0/24 via 192.0.2.1
    ip -n wan addr add 10.2.0.15/24 dev eth0
    ip -n wan addr add 10.2.0.16/32 dev eth0
    ip -n wan neigh replace 10.2.0.4 lladdr 02:00:00:00:02:01 nud permanent dev eth0
    ip -n wan route add 10.50.0.0/24 via 10.2.0.4
    ip -n vpn link add outer type veth peer name eth0 netns lan
    ip -n vpn addr add 198.18.11.1/30 dev outer
    ip -n lan addr add 198.18.11.2/30 dev eth0
    ip -n vpn link set outer up
    ip -n lan link set eth0 up
    for ns in lan vpn; do
        ip -n "$ns" link add wgtest type wireguard
        ip -n "$ns" link set wgtest mtu 1400 addrgenmode none
    done
    ip -n vpn addr add 10.50.0.1/24 dev wgtest
    ip -n lan addr add 10.50.0.2/32 dev wgtest
}

routed_wait() {
    local pattern=$1 reply n
    shift
    for n in {1..50}; do
        reply=$(ctl "$@")
        if [[ $reply == *"$pattern"* ]]; then return 0; fi
        sleep .1
    done
    echo "$* missing $pattern: $reply" >&2
    return 1
}

routed_activate() {
    local hop='192.0.2.2 host-lanp' net=10.50.0.0/24 fib i
    local -a args
    while read -r -a args; do ctl "${args[@]}"; done <policy-mirrors
    # LCP can explicitly enable IPv6 when creating its TAP. Prepare both
    # control ports while down and assign all queues to the same WAL owner.
    local tap queue
    for tap in lcp-lanp lcp-wanp; do
        ip link set "$tap" down
        ip link set "$tap" addrgenmode none
    done
    local placement
    placement=$(ctl show interface rx-placement)
    while read -r tap queue; do
        ctl set interface rx-placement "$tap" queue "$queue" worker 1
    done < <(awk '/^ +tap[0-9]+ +queue [0-9]+/ {print $1, $3}' <<<"$placement")
    placement=$(ctl show interface rx-placement)
    echo "$placement"
    # VPP CLI errors can return success. Check both TAPs on readback.
    awk '/Thread [0-9]+/ {worker=$3}
         $1 ~ /^tap[0-9]+$/ && $2=="queue" {
             if (worker!="(vpp_wk_1):" || seen[$1,$3]++) bad=1
             count[$1]++
         }
         END {exit (bad || length(count)!=2)}' <<<"$placement"
    while read -r -a args; do ctl "${args[@]}"; done <policy-activate
    for tap in lcp-lanp lcp-wanp; do
        ip link set "$tap" addrgenmode none
    done
    while read -r -a args; do ip "${args[@]}"; done <policy-linux
    [[ -z $(ip -6 -o addr show dev lcp-lanp) && -z $(ip -6 -o addr show dev lcp-wanp) ]]
    ip neigh replace 192.0.2.2 lladdr 02:00:00:00:01:02 nud permanent dev lcp-lanp
    for i in 15 16; do
        ip neigh replace "10.2.0.$i" lladdr 02:00:00:00:02:02 nud permanent dev lcp-wanp
    done
    ctl show lcp
    routed_wait 'L3 192.0.2.1/30' show interface address
    routed_wait 'L3 10.2.0.4/24' show interface address
    routed_wait '192.0.2.2' show ip neighbors
    routed_wait '10.2.0.15' show ip neighbors
    routed_wait '10.2.0.16' show ip neighbors
    read -r -a args <policy-install
    ip "${args[@]}"
    routed_wait "$hop" show ip fib "$net"
    read -r -a args <policy-withdraw
    ip "${args[@]}"
    routed_wait '0.0.0.0/0 fib:' show ip fib "$net"
    fib=$(ctl show ip fib "$net")
    [[ $fib == *dpo-drop* && $fib != *"$hop"* ]]
    read -r -a args <policy-install
    ip "${args[@]}"
    routed_wait "$hop" show ip fib "$net"
    ctl show ip fib "$net"
    /lab/audit.test -test.run '^TestRoutedWG$' -test.v
    ip -n vpn link set wgtest up
    ip -n lan link set wgtest up
    ip -n lan route add 10.2.0.0/24 dev wgtest
    ip -n vpn route get 10.2.0.15 from 10.50.0.2 iif wgtest
    ip -n vpn route get 10.50.0.2 from 10.2.0.15 iif eth0
    echo 'LCP VPN return route installed, withdrawn to drop, reinstalled'
}

routed_verify() {
    GFW_LAB_WG_VERIFY=1 /lab/audit.test -test.run '^TestRoutedWG$' -test.v
}

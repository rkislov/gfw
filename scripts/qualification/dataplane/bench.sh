#!/bin/bash
set -euo pipefail
test "$$" = 1 && test "${GFW_FAST_LAB:-}" = 1 || exit 2
test -z "$(ip -o route show default)"
mount -t tmpfs -o size=96M,mode=755 tmpfs /run
mount -t tmpfs -o size=32M,mode=1777 tmpfs /dev/shm
mount -t tmpfs -o size=16M tmpfs /var/log
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
ip link set lo up
bash setup.sh
ip netns exec gfw-fast sysctl -qw net.ipv4.ip_forward=1
agent=$2
engines=("$1")
if [[ $1 == all ]];then engines=(linux flow af-packet af-xdp);fi
for mode in "${engines[@]}";do
  for ns in gfw-left gfw-right;do ip -n "$ns" neigh flush all >/dev/null;done
  if [[ $mode == linux || $mode == flow ]]; then
    ip -n gfw-fast addr add 192.0.2.1/24 dev fast0
    ip -n gfw-fast addr add 198.51.100.1/24 dev fast1
    ip netns exec gfw-fast nft -f "$mode.nft"
  else
    python3 -I bench.py profile "$mode" > /run/config.json
    "$agent" dataplane run /run/config.json 25 >/run/agent.log 2>&1 & pid=$!
    for _ in {1..120};do
      if test -s /run/gfw-fast/trial || ! kill -0 "$pid" 2>/dev/null;then break;fi
      sleep .1
    done
    test -s /run/gfw-fast/trial || { tail -5 /run/agent.log >&2;exit 1; }
  fi
  ip netns exec gfw-right taskset -c "$GFW_BENCH_CPUS" python3 -I bench.py server & server=$!
  for _ in {1..30}; do test ! -f /run/bench.ready || break; sleep .1; done
  test -f /run/bench.ready
  ip netns exec gfw-left taskset -c "$GFW_BENCH_CPUS" python3 -I bench.py client "$mode"
  wait "$server"
  unlink /run/bench.ready
  if [[ $mode == linux || $mode == flow ]];then
    ip -n gfw-fast addr del 192.0.2.1/24 dev fast0
    ip -n gfw-fast addr del 198.51.100.1/24 dev fast1
    if [[ $mode == flow ]]; then
      ip netns exec gfw-fast nft -j list table inet gfw_flow | python3 -I bench.py counters
      ip netns exec gfw-fast nft delete table inet gfw_flow
    fi
    ip netns exec gfw-fast nft delete table inet gfw
  else
    "$agent" dataplane stop "$(cat /run/gfw-fast/trial)"
    wait "$pid"
  fi
done

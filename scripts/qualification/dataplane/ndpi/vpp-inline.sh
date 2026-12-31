#!/bin/bash
# Run only as /bin/bash /lab/vpp-inline.sh in a disposable --network none
# container with NET_RAW, NET_ADMIN, SYS_ADMIN and a read-only /lab.
# Traffic stays on test veths. No nftables, NFQUEUE or external endpoints.
set -euo pipefail
export LC_ALL=C
if [[ $$ != 1 || $EUID != 0 || ${GFW_AUDIT_LAB:-} != isolated || -e /run/gfw-agent ]]; then
 echo "Requires isolated lab container as PID 1" >&2
 exit 2
fi
python3 -I - <<'PY'
import os, socket, subprocess
assert {i for _, i in socket.if_nameindex()} == {"lo"}, "use --network none"
for cmd in (["route"], ["-6", "route"], ["netns", "list"]):
    assert not subprocess.check_output(["ip", *cmd]).strip(), cmd
assert {1, 2} <= os.sched_getaffinity(0), "need vCPUs 1 and 2"
PY
# Restrict every child, including the generator and compiler, to non-panel CPUs.
mask=$(python3 -I -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0)-{0}))))')
taskset -pc "$mask" "$$"
ipsmask=$(python3 -I -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0)-{1,2}) or [1])))')
work=/tmp/gfw-ndpi
mkdir -m 700 "$work"
cd "$work"
mkdir logs
cleanup() {
 rc=$?
 set +e
 if ((rc)); then
  ctl show interface
  ctl show gfw ndpi
  ctl show errors
  ip -n ips -s link; ip -s link
  ip -n b -br -s link
  grep -Ei 'af-packet|afp:|leftips|rightips' suricata.log |tail -28
  if [[ -n ${ips:-} ]]; then kill -INT "$ips"; wait "$ips"; ips=;fi
  grep -E '^(decoder.pkts|ips.|capture.)' logs/stats.log|tail -18
  for f in suricata.log logs/suricata.log vpp.log; do [[ ! -e $f ]] || tail -50 "$f"; done
 fi
 if [[ -n ${ips:-} ]]; then kill -TERM "$ips"; fi
 if [[ -n ${vpp:-} ]]; then kill -TERM "$vpp"; fi
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
plugin=$(find /usr/lib -name af_packet_plugin.so -print -quit)
test -f "$plugin"
cc -O2 -fPIC -shared /lab/vpp_ndpi.c -ldl -o "$(dirname "$plugin")/gfw_ndpi_plugin.so"
for ns in a b ips; do ip netns add "$ns"; done
# Topology: a -> host-a -> host-left -> leftips | rightips -> host-right -> host-b -> b.
# Neither the IPS namespace nor the VPP namespace owns an IP address.
link() {
 local name=$1 ns=$2 peer=$3
 ip link add name "$name" type veth peer name "$peer" netns "$ns"
 ip link set dev "$name" addrgenmode none
 ip -n "$ns" link set "$peer" addrgenmode none
 # Leave TX checksum capability on for VPP AF_PACKET. Checksums are
 # completed on the sending namespace peers. Use the GFW qdisc mode.
 ethtool -K "$name" gro off gso off tso off >/dev/null
 ip netns exec "$ns" ethtool -K "$peer" tx off gro off gso off tso off >/dev/null
 ip link set dev "$name" mtu 1500 promisc on up
 ip -n "$ns" link set "$peer" mtu 1500 promisc on up
}
link a a eth0
link b b eth0
link left ips leftips
link right ips rightips
for n in 1 2; do
 if ((n==1)); then ns=a; else ns=b; fi
 ip -n "$ns" link set eth0 address "02:00:00:00:01:0$n"
 ip -n "$ns" addr add "192.0.2.$n/24" dev eth0
 ip -n "$ns" neigh replace "192.0.2.$((3-n))" lladdr "02:00:00:00:01:0$((3-n))" nud permanent dev eth0
done
test -z "$(ip -n ips route)"
test -z "$(ip -n ips -6 route)"
cat >vpp.conf <<'CONF'
unix { nodaemon cli-listen /tmp/gfw-ndpi/cli.sock runtime-dir /tmp/gfw-ndpi }
cpu { main-core 1 corelist-workers 2 }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_ndpi_plugin.so { enable } }
buffers { buffers-per-numa 8192 page-size default }
CONF
vpp -c "$work/vpp.conf" >vpp.log 2>&1 &
vpp=$!
for i in {1..200}; do [[ ! -S cli.sock ]] || break; kill -0 "$vpp"; sleep .05; done
test -S cli.sock
ctl() { timeout 10 vppctl -s "$work/cli.sock" "$@" | tr -d '\r'; }
ctl show version
ctl show threads | tee threads
grep -q vpp_wk_0 threads
if grep -q vpp_wk_1 threads; then exit 1; fi
for p in a left b right; do
 ctl create host-interface name "$p" v2 rx-size 2048 rx-per-block 8192 qdisc-bypass-disable | grep -Fx "host-$p"
 ctl set interface rx-placement "host-$p" queue 0 worker 0
done
for pair in 'a left' 'b right'; do
 read -r p q <<<"$pair"
 ctl set interface l2 xconnect "host-$p" "host-$q"
 ctl set interface l2 xconnect "host-$q" "host-$p"
done
ctl gfw ndpi host-left host-right | grep -F 'GFW nDPI enabled'
for p in a left b right; do ctl set interface state "host-$p" up; done
ctl show interface rx-placement | tee placement
awk '/Thread [0-9]+/ {worker=($0 ~ /vpp_wk_0/)}
 /host-(a|b|left|right) queue 0/ {if (!worker) bad=1; seen[$1]++}
 END {exit (bad || length(seen)!=4)}' placement

# Source-MAC filters also exclude outgoing copies on the opposite socket.
# Preserve the stock protocol variables used by the ET Open rules.
cat >inline.yaml <<'YAML'
%YAML 1.1
---
# These two devices are the opposite directions of a single L2 segment.
livedev:
  use-for-tracking: false
af-packet:
  - interface: leftips
    threads: 1
    cluster-id: 91
    cluster-type: cluster_flow
    defrag: no
    use-mmap: yes
    tpacket-v3: no
    copy-mode: ips
    copy-iface: rightips
    bpf-filter: "ether src 02:00:00:00:01:01"
  - interface: rightips
    threads: 1
    cluster-id: 92
    cluster-type: cluster_flow
    defrag: no
    use-mmap: yes
    tpacket-v3: no
    copy-mode: ips
    copy-iface: leftips
    bpf-filter: "ether src 02:00:00:00:01:02"
YAML
threads=${GFW_LAB_NDPI_THREADS:-1}
[[ $threads == 1 || $threads == 2 ]] || exit 2
if [[ $threads == 2 ]]; then
 sed -i 's/^    threads: 1$/    threads: 2/' inline.yaml
fi
echo "IPS threads per interface $threads"
echo 'drop udp any any -> any 9002 (msg:"GFW inline marker"; content:"audit-deny"; sid:1002001; rev:1;)' >inline.rules
echo 'drop http any any -> any 80 (msg:"GFW inline HTTP"; flow:established,to_server; http.uri; content:"/audit-block"; sid:1002002; rev:1;)' >>inline.rules
et=0
if [[ -f /lab/all.rules.gz ]]; then
 gzip -dc /lab/all.rules.gz >>inline.rules
 et=$(grep -c '^alert ' inline.rules)
 ((et>0))
fi
suricata --build-info | grep -Ei 'Hyperscan support:[[:space:]]+yes'
ip netns exec ips taskset -c "$ipsmask" suricata -vvv -c /etc/suricata/suricata.yaml \
 --include "$work/inline.yaml" --af-packet --runmode workers --set stream.inline=yes \
 --set mpm-algo=hs --set spm-algo=hs --set threading.set-cpu-affinity=no \
 -S "$work/inline.rules" -l "$work/logs" >suricata.log 2>&1 &
ips=$!
for i in {1..1800}; do
 kill -0 "$ips"
 if grep -qi 'engine started' suricata.log logs/suricata.log 2>/dev/null; then break; fi
 sleep .1
done
grep -i 'engine started' suricata.log logs/suricata.log
grep -E " $((et+2)) rules successfully loaded, 0 rules failed, 0( rules skipped)?$" logs/suricata.log
grep -Ei 'Hyperscan|mpm.*hs|spm.*hs' suricata.log logs/suricata.log | head -10 || true
ctl show gfw ndpi
sleep 2
timeout 60 python3 -I /lab/traffic.py
ctl show gfw ndpi | tee counts
grep -E '^GFW nDPI packets 526 dns 512 other 14 errors 0 active 11 evicted 0 left 265 right 261$' counts
python3 -I /lab/compare.py /tmp/gfw-ndpi.jsonl "$work/cli.sock"
pairs=0
if [[ ${GFW_LAB_NDPI_RATES:-} == 1 ]]; then
 ((et>0))
 timeout 60 python3 -I /lab/pressure.py "$vpp" "$ips" | tee pressure.log
 pairs=$(awk '/^pressure pairs /{print $3}' pressure.log)
 ((pairs>0))
 ctl show gfw ndpi | tee totals
 grep -E "^GFW nDPI packets $((526+2*pairs)) dns $((512+2*pairs)) other 14 errors 0 active 19 evicted 0 left $((265+pairs)) right $((261+pairs))$" totals
fi
kill -INT "$ips"
timeout 20 tail --pid="$ips" -f /dev/null
wait "$ips"
ips=
python3 -I - "$pairs" <<'PY'
import json
import sys
extra = int(sys.argv[1])*2
stats = {}
with open("logs/stats.log") as f:
    for row in f:
        fields = [x.strip() for x in row.split("|")]
        if len(fields) == 3 and fields[1] == "Total":
            stats[fields[0]] = int(fields[2])
for key, expected in {"decoder.pkts": 526+extra, "ips.accepted": 524+extra, "ips.blocked": 2, "ips.drop_reason.rules": 2}.items():
    assert stats.get(key) == expected, (key, stats.get(key))
    print(key, stats[key])
assert stats.get("capture.kernel_drops", 0) == 0
with open("logs/eve.json") as f:
    alerts = [e for line in f if (e := json.loads(line)).get("alert", {}).get("signature_id") in (1002001, 1002002)]
assert len(alerts) == 2, alerts
e = alerts[0]
assert (e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"]) == ("192.0.2.1",46000,"192.0.2.2",9002)
assert e["alert"]["action"] == "blocked", e
assert e["alert"]["signature_id"] == 1002001
e = alerts[1]
assert (e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"]) == ("192.0.2.11",47001,"192.0.2.12",80)
assert e["alert"]["signature_id"] == 1002002 and e["alert"]["action"] == "blocked", e
print("Suricata sid=1002001,1002002 action=blocked")
PY
ctl show interface
echo "PASS VPP bidirectional nDPI and Suricata AF_PACKET IPS"

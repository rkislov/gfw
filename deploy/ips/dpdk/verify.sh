#!/bin/bash
# Run as PID 1 with --network none. No NIC, netns or packet generator.
set -euo pipefail
[[ $$ == 1 && $EUID == 0 && ${GFW_AUDIT_LAB:-} == isolated ]]
[[ $(ls /sys/class/net) == lo ]]
[[ -z $(ip -6 route show) ]]
[[ -z $(ip route show) ]]
[[ -z ${LD_PRELOAD:-} ]]
ulimit -c 0
mkdir -p /run/gfw-fast
cd /run/gfw-fast
pmd=/usr/lib/x86_64-linux-gnu/dpdk/pmds-24.0
cp /lab/memif.so "$pmd/librte_net_memif.so.24.0"
cp /lab/ring.so "$pmd/librte_mempool_ring.so.24.0"
sed 's/threads: 1$/threads: 2/;s/cpu: \[ 4, 5 \]$/cpu: [ 4, 5, 6, 7 ]/' /lab/memif.yaml >memif.yaml
# This shutdown-only test does not require the throughput lab's page pool.
sed -i '/^    huge-dir:/c\    no-huge:
       /^    huge-unlink:/d' memif.yaml
[[ $(grep -c 'threads: 2' memif.yaml) == 2 ]]
grep -Fqx '        cpu: [ 4, 5, 6, 7 ]' memif.yaml
cat > startup.conf <<'CONF'
unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
cpu { main-core 1 corelist-workers 2,3 }
plugins { plugin default { disable } plugin memif_plugin.so { enable } }
buffers { buffers-per-numa 32768 page-size default }
CONF
vpp -c "$PWD/startup.conf" >vpp.log 2>&1 &
vpp=$!
cleanup() {
    rc=$?
    if [[ -n ${ips:-} ]]; then kill -TERM "$ips" 2>/dev/null || true; fi
    kill -TERM "$vpp" 2>/dev/null || true
    if ((rc)); then cat vpp.log; fi
    if [[ -e ips.log ]]; then cat ips.log; fi
    exit "$rc"
}
trap cleanup EXIT
for i in {1..100}; do
    [[ ! -S cli.sock ]] || break
    kill -0 "$vpp"
    sleep .05
done
ctl() { timeout 5 vppctl -s "$PWD/cli.sock" "$@" | tr -d '\r'; }
for n in 0 1; do
    i=$((n+1))
    ctl create memif socket id "$i" filename "$PWD/ips$n.sock"
    ctl create interface memif id "$n" socket-id "$i" master rx-queues 2 tx-queues 2 ring-size 8192 buffer-size 2048
    ctl set interface state "memif$i/$n" up
done
echo 'drop udp any any -> any 9002 (msg:"GFW marker"; content:"audit-deny"; sid:1002001; rev:1;)' >inline.rules
/usr/bin/suricata --dpdk --runmode workers -c /etc/suricata/suricata.yaml \
    --include "$PWD/memif.yaml" --set stream.inline=yes -S "$PWD/inline.rules" -l /tmp >ips.log 2>&1 &
ips=$!
for i in {1..120}; do
    grep -qi 'engine started' ips.log && break
    kill -0 "$ips"
    sleep .1
done
grep -Ei 'Threads created.*W: 4 .*Engine started' ips.log
ctl show memif | tee links
[[ $(grep -c 'flags admin-up connected' links) == 2 ]]
[[ $(grep -c 'num-s2m-rings 2 num-m2s-rings 2' links) == 2 ]]
kill -INT "$ips"
wait "$ips"
ips=
for n in 0 1; do
    [[ $(grep -c "net_memif$n: DPDK port $n stopped and closed" ips.log) == 1 ]]
    grep -q "net_memif$n: packets: 0, drops: 0 " ips.log
done
if grep -Eiq 'Invalid memory|EAL: Error|segmentation fault|^E:' ips.log; then exit 1; fi
echo "PASS two memifs, two queues each, four workers, clean shutdown"

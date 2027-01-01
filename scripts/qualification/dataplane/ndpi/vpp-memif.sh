#!/bin/bash
# Disposable podman lab only. Shared netns with an isolated ClickHouse.
set -euo pipefail
export LC_ALL=C
ulimit -c 0
[[ $$ == 1 && $EUID == 0 && ${GFW_AUDIT_LAB:-} == isolated && ${GFW_DIRECT_LAB:-} == 1 ]]
python3 -I - <<'PY'
import os, socket, subprocess
assert {i for _, i in socket.if_nameindex()} == {"lo"}
for cmd in (["route"], ["-6","route"], ["netns","list"]):
    assert not subprocess.check_output(["ip", *cmd]).strip()
assert set(range(1,8)) <= os.sched_getaffinity(0)
PY
mkdir -m 700 /run/gfw-agent /run/gfw-fast /tmp/ips
cd /run/gfw-fast
native=${GFW_LAB_NATIVE:-0}
tx_worker=${GFW_LAB_TX_WORKER:-off}
pair=${GFW_LAB_PAIR:-0}
tx_ring=${GFW_LAB_TX_RING:-0}
[[ $tx_ring == 0 || ( $tx_ring == 1 && $pair == 1 && $tx_worker =~ ^(wan|both)$ ) ]]
profiles=${GFW_LAB_L7_HOSTS:-0}
extra_names=0
cache=${GFW_LAB_L7_CACHE:-0}
defaults=${GFW_LAB_L7_DEFAULTS:-0}
host_rev=215
if [[ -n ${GFW_LAB_L7_APPS:-} ]];then
  extra_names=12
  host_rev=216
  if [[ $cache == 1 ]];then host_rev=217;fi
fi
xsk=${GFW_LAB_XSK_QUEUES:-}
sample=${GFW_LAB_SHADOW:-0}
if [[ $native == 1 ]];then
 [[ $sample == 0 && $GFW_LAB_IDENTITY == 1 ]]
 [[ ( $GFW_LAB_SHARE == local && $GFW_LAB_REMOTE == 0 ) ||
    ( $GFW_LAB_SHARE == 1 && $GFW_LAB_REMOTE == 1 && ( $tx_worker =~ ^(wan|both)$ || ( $pair == 1 && $tx_worker == off && ${GFW_LAB_L7_COMPARE:-0} == 1 ) ) && -z $xsk ) ]]
 sample=1
else
pmd=/usr/lib/x86_64-linux-gnu/dpdk/pmds-24.0
cp /lab/memif.so "$pmd/librte_net_memif.so.24.0"
cp /lab/ring.so "$pmd/librte_mempool_ring.so.24.0"
fi
cp /lab/gfw_audit_plugin.so /usr/lib/x86_64-linux-gnu/vpp_plugins/
ctl() {
 local msg
 msg=$(timeout 10 vppctl -s /run/gfw-fast/cli.sock "$@" | tr -d '\r')
 if [[ -n $msg ]]; then echo "$msg"; fi
 if [[ $1 != show && -n $msg && $msg != GFW* && $msg != host-* && $msg != memif* ]]; then
   echo "Unexpected reply to $*" >&2
   return 1
 fi
}
cleanup() {
 rc=$?
 set +e
 if [[ $sample == 1 && -n ${load_pid:-} ]];then
   : >/tmp/gfw-load.stop
   wait "$load_pid" || { echo 'GFW load sampler failed' >&2;rc=1; }
   if [[ -s /tmp/gfw-load.err ]];then tail -5 /tmp/gfw-load.err >&2;fi
   sed 's/^/GFW load /' /tmp/gfw-load.jsonl
 fi
 if ((rc)); then
   for f in /tmp/vpp /tmp/suri /tmp/audit; do [[ ! -e $f ]] || tail -9 "$f" |cut -c1-245;done
   if [[ -S cli.sock ]]; then ctl show interface; ctl show errors |tail -18;ctl show gfw wal stats; if [[ $native == 0 ]];then ctl show gfw ips-credit;fi;fi
 fi
 for pid in ${ips:-} ${vpp:-} ${agent:-}; do kill -TERM "$pid" 2>/dev/null;done
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
/lab/audit.test -test.run '^TestDirectPolicy$' -test.v
# Dedicated IPS cores by default. Share idle RX time only by explicit opt-in.
case ${GFW_LAB_TX_CPU:-2} in
 2) tx=2;rx=1;collector=1,2 ;;
 1) tx=1;rx=2;collector=2,3 ;;
 *) exit 2 ;;
esac
procs=2
if [[ ${GFW_LAB_SHARE:-0} == local ]];then
 [[ ${GFW_LAB_REMOTE:-0} == 0 && $tx == 1 ]]
 # 4,5 also serve ClickHouse. Let the collector run on the reply
 # workers during TX, then lend it the sender when TX finishes.
 collector=6,7
 export GFW_IPS_SHARED_CPUS=4,5,6,7
elif [[ ${GFW_LAB_SHARE:-0} == 1 ]];then
 [[ ${GFW_LAB_REMOTE:-0} == 1 && $tx == 2 ]]
 collector=1,6,7
 if [[ ${GFW_LAB_RELAY_SPREAD:-0} == irq6 || ${GFW_LAB_WAL_SPREAD:-0} == storage ]];then collector=1,4,7;fi
 procs=3
 export GFW_IPS_SHARED_CPUS=4,5,6,7
fi
audit_test=TestDirectAudit
if [[ $native == 1 && ${GFW_LAB_WAL:-collector} == sendfile ]];then
 if [[ ${GFW_LAB_WAL_DISK:-0} == 1 ]];then
   wal=/var/lib/gfw-vpp-wal
   [[ $(stat -c '%u:%a' "$wal") == 0:700 && -z $(ls -A "$wal") ]]
   awk '$5=="/var/lib/gfw-vpp-wal" && / - ext4 / {ok=1} END{exit !ok}' /proc/self/mountinfo
   echo 'GFW WAL mount=ext4'
 else
   mkdir -m700 /var/lib/gfw-vpp-wal
 fi
 audit_test=TestNativeWAL
 encoding=RowBinary
 if [[ ${GFW_LAB_NATIVE_WAL:-0} == 1 ]];then
   encoding=Native
   touch /run/gfw-fast/native-format
   if [[ ${GFW_LAB_PACK_WAL:-0} == 1 ]];then
     touch /run/gfw-fast/pack-wal
     if [[ ${GFW_LAB_WAL_ZSTD:-0} == 1 ]];then
       touch /run/gfw-fast/zstd-wal
       echo 'GFW requested WAL ZSTD'
     else
       echo 'GFW requested WAL LZ4'
     fi
   fi
   if [[ ${GFW_LAB_DELIVERY:-off} != off ]];then
     [[ $GFW_LAB_DELIVERY =~ ^(measure|bounded|adaptive)$ && ${GFW_LAB_GROUP_WAL:-0} == 0 &&
        ${GFW_LAB_BURST:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 1 ]]
     touch /run/gfw-fast/measure-wal
     if [[ -n ${GFW_LAB_WAL_BACKING:-} ]];then
       [[ ${GFW_LAB_WAL_DISK:-0} == 1 && $(stat -f -c %T "$wal") == ext2/ext3 ]]
       (( $(stat -f -c %a "$wal") * $(stat -f -c %S "$wal") >= 7*1024*1024*1024 ))
       touch /run/gfw-fast/volume-wal
     fi
     if [[ $GFW_LAB_DELIVERY != measure ]];then touch /run/gfw-fast/bounded-wal;fi
     if [[ ${GFW_LAB_WAL_JOIN:-0} =~ ^(1|small|adjacent|adjacent-read)$ ]]; then
       [[ $GFW_LAB_DELIVERY != measure && $GFW_LAB_PACK_WAL == 1 ]]
       if [[ $GFW_LAB_WAL_JOIN == small ]];then touch /run/gfw-fast/join-small-wal
       elif [[ $GFW_LAB_WAL_JOIN == adjacent-read ]];then touch /run/gfw-fast/{join-adjacent-wal,read-pair-wal}
       elif [[ $GFW_LAB_WAL_JOIN == adjacent ]];then touch /run/gfw-fast/join-adjacent-wal
       else touch /run/gfw-fast/join-wal;fi
     fi
     if [[ ${GFW_LAB_WAL_PAIR:-0} == 1 ]]; then
       [[ $GFW_LAB_DELIVERY != measure && $GFW_LAB_WAL_SPREAD == storage && $GFW_LAB_PACK_WAL == 1 ]]
       touch /run/gfw-fast/pair-wal
     fi
     if [[ $GFW_LAB_DELIVERY == adaptive ]];then touch /run/gfw-fast/adaptive-wal;fi
     echo "GFW requested delivery $GFW_LAB_DELIVERY"
   fi
   if [[ ${GFW_LAB_GROUP_WAL:-0} == 1 ]];then
     touch /run/gfw-fast/group-wal
     echo 'GFW requested WAL grouping'
   fi
 fi
fi
if [[ $native == 1 ]];then
 echo "Independent verifier cores=$collector"
else
 echo "Collector mode=$GFW_LAB_QUEUE_MODE cores=$collector GOMAXPROCS=$procs"
fi
GOMAXPROCS=$procs taskset -c "$collector" /lab/audit.test -test.run "^${audit_test}$" -test.v -test.timeout=2h >/tmp/audit 2>&1 &
agent=$!
responder=3
if [[ $native == 1 ]];then
 responder=2
 if [[ $tx_worker != off || $pair != 0 ]];then
   # CPU 2 is reserved for VPP. Use the same placement in the control run. Keep the socket receiver off its run queue.
   # CPU 7 also serves the two sleeping WAL uploaders, CPU 1 the pacer.
   responder=7
   rx=1
 fi
fi
if [[ ${GFW_LAB_REMOTE:-0} == 1 ]];then
 if [[ ${GFW_LAB_RELAY_SPREAD:-0} == irq6 ]];then
   echo "Placement external=1 relay=1 reader=5 responder=7 collector=$collector"
 elif [[ ${GFW_LAB_RELAY_SPREAD:-0} == 1 ]];then
   echo "Placement external=1 relay=1,4,5 reader=4,5,6 responder=4,5,7 collector=$collector"
 elif [[ $native == 1 ]];then
   echo "Placement external=1 relay=1 reader=6 responder=7 collector=$collector"
 else
   echo "Placement external=1 relay=1 reader=2 responder=3 collector=$collector"
 fi
else
 echo "Placement sender=$tx reader=$rx responder=$responder collector=$collector"
fi
for i in {1..300};do [[ ! -s /tmp/direct-ready ]] || break; kill -0 "$agent"; sleep .1;done
test -s /tmp/direct-ready
lcp=${GFW_LAB_LCP:-0}
home_net=192.0.2.0/24
if [[ $lcp == 1 ]];then
 source /lab/routed.sh
 routed_prepare
 home_net=10.50.0.0/24
else
for ns in lan wan;do
 port=${ns}p
 ip netns add "$ns"
 ip link add "$port" type veth peer name eth0 netns "$ns"
 ip link set "$port" addrgenmode none
 ip -n "$ns" link set eth0 addrgenmode none
 ethtool -K "$port" gro off gso off tso off >/dev/null
 ip netns exec "$ns" ethtool -K eth0 tx off gro off gso off tso off >/dev/null
 ip link set dev "$port" mtu 1500 promisc on up
 if [[ $ns == lan ]];then i=1; net=192.0.2;else i=2;net=198.51.100;fi
 ip -n "$ns" link set eth0 address "02:00:00:00:0$i:02" mtu 1500 up
 ip -n "$ns" addr add "$net.2/24" dev eth0
 ip -n "$ns" neigh replace "$net.1" lladdr "02:00:00:00:0$i:01" nud permanent dev eth0
 ip -n "$ns" route add default via "$net.1"
done
ip -n wan addr add 198.51.100.3/32 dev eth0
ip -n wan neigh replace 198.51.100.10 lladdr 02:00:00:00:02:01 nud permanent dev eth0
fi
if [[ -n $xsk ]];then
 # A veth-only lab normally cannot qualify zero-copy. Reject this run
 # before starting VPP rather than claiming AF_PACKET measurements.
 [[ $native == 1 && $xsk =~ ^(1|2|4|8)$ && ${GFW_LAB_SMALL_PAGES:-0} == 0 ]]
 for port in lanp wanp;do
   rxq=(/sys/class/net/"$port"/queues/rx-*)
   [[ ${#rxq[@]} == "$xsk" ]] || exit 1
 done
 grep -q 'plugin af_xdp_plugin.so { enable }' policy-startup
 ! grep -q 'af_packet_plugin' policy-startup || exit 1
 [[ $(grep -c '^create interface af_xdp .* zero-copy$' policy-prepare) == 2 ]]
fi
vpp -c "$PWD/policy-startup" >/tmp/vpp 2>&1 &
vpp=$!
for i in {1..100}; do [[ ! -S cli.sock ]] || break;kill -0 "$vpp";sleep .05;done
ctl show version
while read -r -a args;do
 ctl "${args[@]}"
done <policy-prepare
inside=memif2/1
if [[ $native == 1 ]];then inside=host-lanp;fi
if [[ $lcp == 0 ]];then
 ctl set ip neighbor "$inside" 192.0.2.2 02:00:00:00:01:02 static
 for h in 2 3;do ctl set ip neighbor host-wanp "198.51.100.$h" 02:00:00:00:02:02 static;done
fi
cat >/tmp/inline.rules <<'RULES'
drop udp any any -> any 9002 (msg:"GFW marker"; content:"audit-deny"; sid:1002001; rev:1;)
drop udp any 9003 -> any any (msg:"GFW return"; content:"return-deny"; sid:1002002; rev:1;)
RULES
while read -r -a args;do
 if [[ $sample == 1 && ${args[0]} == gfw && ${args[1]} == wal-async ]];then
   (umask 077; set -C; /lab/linux-compiler </tmp/inline.rules >policy-shadow)
   if [[ $native == 1 ]];then
     if [[ $audit_test == TestNativeWAL && ${GFW_LAB_SMALL_PAGES:-0} == 0 ]];then
       args=(gfw wal-async huge "${args[@]:2}")
     fi
     ctl gfw shadow-load | grep -Fx "GFW native DNS UDP enforcement rules 2 sha256 $(sha256sum policy-shadow | cut -d' ' -f1)"
     if [[ ${GFW_LAB_INDEX:-0} == 1 ]];then
       # Two overlapping SIDs and three synthetic feed hits. The full ET snapshot
       # stays local and is parsed only for observation in the VPP process.
       (
        umask 077;set -C
        if [[ -n ${GFW_LAB_FEED:-} ]];then
          cat /lab/name-controls.rules /lab/web-controls.rules >local.rules
          if [[ $GFW_LAB_FEED == local ]];then
            echo "GFW Feed comparison base=$(gzip -dc /lab/all.rules.gz|sha256sum|cut -d' ' -f1) local=$(sha256sum local.rules|cut -d' ' -f1)"
            for k in dns tls host uri;do
              case $k in
                host) opt=--http-shadow-8;;
                uri) opt=--uri-shadow-8;;
                *) opt=--$k-shadow;;
              esac
              { cat local.rules; gzip -dc /lab/all.rules.gz; } | /lab/linux-compiler "$opt" "$home_net" >policy-"$k"
              echo "GFW Feed image $k $(sha256sum "policy-$k"|cut -d' ' -f1)"
            done
          else
            /lab/linux-compiler --feed-merge-8 "$home_net" /lab/all.rules.gz local.rules "$GFW_LAB_FEED" </lab/et-open.zip >indexes.tar
            tar -xf indexes.tar policy-dns policy-tls policy-host policy-uri
          fi
        else
          {
            echo 'alert dns $HOME_NET any -> any any (msg:"GFW DNS control"; dns.query; bsize:13; content:"AUDIT.example"; nocase; sid:4000000101; rev:1;)'
            echo 'alert dns $HOME_NET any -> any any (msg:"GFW overlapping control"; dns.query; dotprefix; content:".audit.example"; startswith; endswith; nocase; sid:4000000105; rev:1;)'
            gzip -dc /lab/all.rules.gz
          } | /lab/linux-compiler --dns-shadow "$home_net" >policy-dns
          if [[ ${GFW_LAB_TLS:-0} == 1 ]];then
            {
              echo 'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"GFW TLS control"; flow:established,to_server; tls.sni; dotprefix; content:".tls.audit.example"; endswith; nocase; sid:4000000111; rev:1;)'
              echo 'alert tls $HOME_NET any -> any any (msg:"GFW TLS exact"; flow:established,to_server; tls.sni; content:"tls.audit.example"; startswith; endswith; nocase; sid:4000000112; rev:1;)'
              gzip -dc /lab/all.rules.gz
            } | /lab/linux-compiler --tls-shadow "$home_net" >policy-tls
          fi
          if [[ ${GFW_LAB_HOST:-0} != 0 ]];then
            web_rules() {
              if [[ ${GFW_LAB_URI:-0} == 1 ]];then
                cat /lab/web-controls.rules
              else
                echo 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"GFW Host suffix"; flow:established,to_server; http.host; dotprefix; content:".web.audit.example"; endswith; sid:4000000121; rev:1;)'
                echo 'alert http $HOME_NET any -> any any (msg:"GFW Host exact"; flow:established,to_server; http.host; content:"web.audit.example"; startswith; endswith; sid:4000000122; rev:1;)'
              fi
              gzip -dc /lab/all.rules.gz
            }
            web_rules | /lab/linux-compiler "--http-shadow-$GFW_LAB_HOST" "$home_net" >policy-host
            if [[ ${GFW_LAB_URI:-0} == 1 ]];then
              opt=--uri-shadow-8
              if [[ ${GFW_LAB_TCP_WEB:-0} == 1 ]];then opt=--web-shadow-8;fi
              if [[ ${GFW_LAB_FLOWBITS:-0} == 1 ]];then opt=--flow-shadow-8;fi
              web_rules | /lab/linux-compiler "$opt" "$home_net" >policy-uri
            fi
          fi
        fi
        /lab/linux-compiler --expressions >policy-rx <<'RX'
[{"sid":4000000102,"pattern":"^([0-9a-f]{8}[.]){2}audit[.]example$"},
 {"sid":4000000103,"pattern":"^(audit|sample)[.]example$"},
 {"sid":4000000104,"pattern":"^audit[.]invalid$"}]
RX
        python3 -I - <<'IOC' | /lab/linux-compiler --ioc >policy-ioc
import hashlib,json,os
def pin(key,exc):
    return dict(values=[key],exceptions=exc,sha256=hashlib.sha256((key+chr(10)).encode()).hexdigest())
files=[b"gfw-test"*512]
if os.getenv("GFW_LAB_HTTP_CAPTURE") == "1":
    files.append(bytes(range(256))*256)
print(json.dumps(dict(action="log",domains=pin("audit.example",["*.audit.example"]),
    ip=pin("192.0.2.43/32",[]),
    files=[dict(algorithm="sha256",hash=hashlib.sha256(body).hexdigest(),source="isolated") for body in files])))
IOC
       )
       native_args=()
       if [[ ${GFW_LAB_TLS:-0} == 1 ]];then native_args+=(tls);fi
       if [[ ${GFW_LAB_HOST:-0} != 0 ]];then native_args+=(host);fi
       if [[ ${GFW_LAB_URI:-0} == 1 ]];then native_args+=(uri);fi
       if [[ $profiles == 1 ]];then native_args+=(profiles);fi
       if [[ $cache == 1 ]];then native_args+=(cache);fi
       if [[ $defaults == 1 ]];then native_args+=(defaults);fi
       ctl gfw native-index "${native_args[@]}" |tee index-loaded |grep '^GFW MPM literals=2 dns_shadow='
       if [[ -n ${GFW_LAB_FEED:-} ]];then
         for k in dns tls host uri;do
           grep -Fx "GFW loaded image $k $(sha256sum "policy-$k"|cut -d' ' -f1)" index-loaded
         done
       fi
       if [[ $profiles == 1 ]];then
         grep -Fx "GFW L7 host shadow $(sha256sum policy-profiles |cut -d' ' -f1)" index-loaded
         if [[ $host_rev != 215 ]];then
           grep -Fx 'GFW L7 service selectors=21 unmapped=3' index-loaded
           echo "GFW L7 priority=$GFW_LAB_L7_APPS"
         fi
       fi
     fi
   else
   ctl gfw shadow-load hs
   fi
   if [[ ${GFW_LAB_IDENTITY:-0} == 1 ]];then
     ctl gfw test-identity dns | grep -Fx 'GFW test DNS identity enabled'
   fi
   if [[ $native == 0 ]];then ctl show gfw shadow-log |grep -Fx "GFW shadow hs capture 0 overflow 0 fallbacks 0 sha256 $(sha256sum policy-shadow | cut -d' ' -f1)"; fi
 fi
 ctl "${args[@]}"
done <policy-inspect
extra=${GFW_LAB_ACL_EXTRA:-0}
ctl show gfw audit | grep -Fx "GFW audit wan $((10005+profiles+${GFW_LAB_TLS:-0}+extra)) lan $((4+extra))"
if [[ $extra != 0 ]]; then
 ctl gfw acl-check "$extra" |grep -Fx "GFW ACL verified wan=$extra lan=$extra mismatches=0"
fi
ctl show gfw audit return-only | grep -Fx 'GFW return lan'
ctl show gfw wal | grep -Fx 'GFW WAL async'
capacity=32768
if [[ ${GFW_LAB_BURST:-0} == 1 ]];then capacity=524288;fi
ctl show gfw wal stats | grep -F " capacity $capacity "
if [[ $audit_test == TestNativeWAL ]];then
 ctl show gfw wal format | grep -Fx "GFW WAL backend=VPP encoding=$encoding upload=sendfile"
 ctl show gfw wal direct | grep '^GFW direct '
 if [[ ${GFW_LAB_WAL_SPREAD:-0} =~ ^(1|storage)$ ]];then
   # Change only the test process in this PID namespace. Never move a
   # packet worker or change IRQ affinity on the management interface.
   [[ ( $tx_worker != off || ( $GFW_LAB_WAL_SPREAD == storage && $pair == 1 ) ) &&
      $GFW_LAB_REMOTE == 1 && $GFW_LAB_SHARE == 1 ]]
   python3 -IB - "$vpp" "${GFW_LAB_RELAY_SPREAD:-0}" "$GFW_LAB_WAL_SPREAD" "$agent" <<'PY'
import os
from pathlib import Path
import sys
import time

tasks = Path("/proc") / sys.argv[1] / "task"
expected = {"gfw-wal": 6, "gfw-insert-0": 7, "gfw-insert-1": 7}
if os.getenv("GFW_LAB_WAL_PAIR") == "1":
    expected["gfw-wal-pair"] = 3
for _ in range(100):
    found = [(p, (p / "comm").read_text().strip()) for p in tasks.iterdir()]
    active = [(p, name) for p, name in found if name in expected]
    if sorted(name for _, name in active) == sorted(expected):
        break
    time.sleep(.01)
else:
    raise SystemExit("WAL threads missing or ambiguous")
for path, name in active:
    tid = int(path.name)
    own = expected[name]
    if os.sched_getaffinity(tid) != {own} or (path / "comm").read_text().strip() != name:
        raise SystemExit("unexpected WAL placement")
    allowed = {4, 7} if sys.argv[2] == "irq6" else {4, 5, own}
    if sys.argv[3] == "storage":
        allowed -= {3, 6}
    os.sched_setaffinity(tid, allowed)
    if os.sched_getaffinity(tid) != allowed:
        raise SystemExit("WAL placement failed")
if sys.argv[3] == "storage":
    if os.sched_getaffinity(int(sys.argv[4])) != {1, 4, 7}:
        raise SystemExit("unexpected verifier CPU mask")
    print("GFW scheduler WAL=4,5 ClickHouse_sender=4,5,7 verifier=1,4,7")
elif sys.argv[2] == "irq6":
    print("GFW scheduler WAL=4,7 ClickHouse_sender=4,7")
else:
    print("GFW scheduler WAL=4,5,6 ClickHouse_sender=4,5,7")
PY
 else
   echo 'GFW scheduler WAL=6 ClickHouse_sender=7'
 fi
 touch /tmp/wal-active
fi
if [[ $lcp == 0 ]];then ctl show nat44 interfaces;fi
if [[ $native == 0 ]];then
if [[ ${ET_OPEN:-} == 1 ]];then gzip -dc /lab/all.rules.gz >>/tmp/inline.rules;fi
expected=$(grep -Ec '^(alert|drop) ' /tmp/inline.rules)
if [[ ${ET_OPEN:-} == 1 ]];then ((expected > 2));fi
if [[ ${GFW_LAB_SMALL_PAGES:-0} == 1 ]]; then
 sed '/^    huge-dir:/c\    no-huge:
      /^    huge-unlink:/d' /lab/memif.yaml >memif.yaml
else
 cp /lab/memif.yaml memif.yaml
fi
# A private page valid for one run only. A missing patch or queue must
# prevent activation, even when both memif links report "connected".
(umask 077; set -C; : >ips.credits; truncate -s 4096 ips.credits)
GFW_IPS_CREDITS="$PWD/ips.credits" /usr/bin/suricata --dpdk --runmode workers -c /etc/suricata/suricata.yaml --include "$PWD/memif.yaml" --set outputs.1.eve-log.enabled=no --set mpm-algo=hs --set stream.inline=yes --set stats.interval=1 -S /tmp/inline.rules -l /tmp/ips >/tmp/suri 2>&1 &
ips=$!
for i in {1..600};do grep -qi 'engine started' /tmp/suri && break; kill -0 "$ips";sleep .5;done
grep -i 'engine started' /tmp/suri
grep -F " $expected rules successfully loaded, 0 rules failed" /tmp/ips/suricata.log
grep -F 'GFW IPS port' /tmp/suri || :
if [[ ${GFW_LAB_SHARE:-0} == local ]];then
 for cpu in 4 5 6 7;do
   [[ $(grep -c "GFW IPS port .* CPU $cpu shared lcore " /tmp/suri) == 1 ]]
 done
fi
if grep -iE 'failed to compile hyperscan database|compile error:|failed to allocate scratch|failed to query database size' /tmp/suri /tmp/ips/suricata.log; then
 echo 'Incomplete Hyperscan database' >&2
 exit 1
fi
fi
[[ $(ctl show gfw audit images) == "GFW images wan $(sha256sum policy-wan | cut -d' ' -f1) lan $(sha256sum policy-lan | cut -d' ' -f1)" ]]
[[ $(ctl show gfw l7) == "GFW L7 $(sha256sum policy-l7 | cut -d' ' -f1)" ]]
if [[ $native == 0 ]];then
ctl show memif > links
[[ $(grep -c 'flags admin-up connected' links) == 2 ]]
queues=${GFW_IPS_QUEUES:-2}
grep -Fq "W: $((queues*2)) " /tmp/suri
python3 -I - "$ips" <<'PY'
import os, sys
from pathlib import Path
workers = {}
for task in Path(f'/proc/{sys.argv[1]}/task').iterdir():
    name = (task / 'comm').read_text().strip()
    if name.startswith('W#') and 'net_memif' in name:
        workers[name] = sorted(os.sched_getaffinity(int(task.name)))
print('Suricata CPU', workers)
if len(workers) != 4 or sorted(workers.values()) != [[4],[5],[6],[7]]:
    raise SystemExit('unexpected IPS worker placement')
PY
for process in "VPP:$vpp" "Suricata:$ips";do
 kb=$(awk '/^(Private|Shared)_Hugetlb:/ {sum+=$2} END {print sum+0}' "/proc/${process#*:}/smaps")
 echo "${process%:*} HugeTLB resident=${kb} KiB"
 if [[ ${GFW_LAB_SMALL_PAGES:-0} != 1 ]];then ((kb > 0));fi
done
[[ $(grep -c "num-s2m-rings $queues num-m2s-rings $queues " links) == 2 ]]
fi
while read -r -a args;do ctl "${args[@]}";done <policy-placement
ctl show interface rx-placement | tee placement
if [[ $native == 0 ]];then
for n in 0 1;do
 dev=memif$((n+1))/$n
 ctl show interface tx-hash "$dev" | grep -F 'name: gfw-ips-sym '
 ctl show hardware-interfaces "$dev" >"hardware$n"
 [[ $(grep -Ec '^[[:space:]]*[0-9]+[[:space:]]+yes[[:space:]]+0-2[[:space:]]*$' "hardware$n") == "$queues" ]]
 awk -v n="$n" -v dev="$dev" -v count="$queues" '
 /Thread [0-9]+/ {worker=($0 ~ ("vpp_wk_" n))}
 $1==dev && $2=="queue" {if (!worker || $4!="(polling)") bad=1;seen[$3]++}
 END {for(i=0;i<count;i++)if(seen[i]!=1)bad=1;exit bad}' placement
done
fi
awk -v native="$native" -v nq="${xsk:-1}" '/Thread [0-9]+/ {worker=$3}
 $1=="host-lanp" || $1=="host-wanp" {
   want=($1=="host-lanp" && !native ? "(vpp_wk_0):" : "(vpp_wk_1):")
   if (worker!=want || $2!="queue" || $3!~/^[0-9]+$/ || $3>=nq || $4!="(polling)") bad=1
   seen[$1,$3]++
 }
 END {for(i=0;i<nq;i++) if(seen["host-lanp",i]!=1 || seen["host-wanp",i]!=1) bad=1; exit bad}' placement
if [[ $tx_worker != off ]];then
 [[ $audit_test == TestNativeWAL && $tx_worker =~ ^(wan|both)$ ]]
 ctl gfw tx-worker "$tx_worker" |grep -Fx "GFW TX owner=2 sender=1 ports=$tx_worker"
fi
if [[ $pair == 1 ]];then
 [[ $audit_test == TestNativeWAL ]]
 pair_options=()
 if [[ $tx_worker != off ]];then
   [[ $GFW_LAB_REMOTE == 1 && ${GFW_LAB_L7_COMPARE:-0} == 1 && ${GFW_LAB_URI:-0} == 1 &&
      ${GFW_LAB_HOST:-0} == 8 && ${GFW_LAB_WAL_SPREAD:-0} == storage ]]
   pair_options=(with-tx)
   if [[ $tx_ring == 1 ]];then pair_options=(with-ring);fi
 fi
 ctl gfw pair "${pair_options[@]}" |tee pair-start
 grep -Fxq "GFW pair owner=2 helper=1 shards=2" pair-start
 if [[ $tx_ring == 1 ]];then grep -Fxq "GFW ring-input worker=1 polling" pair-start;fi
fi
if [[ $native == 0 ]];then [[ $(head -1 policy-activate) == "gfw ips-credit queues $queues" ]];fi
if [[ $lcp == 1 ]];then
 routed_activate
else
 while read -r -a args;do ctl "${args[@]}";done <policy-activate
fi
if [[ $native == 1 ]];then
 if [[ $audit_test == TestNativeWAL && ${GFW_LAB_SMALL_PAGES:-0} == 0 ]];then
   wal_kb=$(ctl show gfw wal memory | tee /dev/stderr | sed -n 's/^GFW WAL HugeTLB=\([0-9]*\) KiB$/\1/p')
   resident=$(awk '/^(Private|Shared)_Hugetlb:/ {sum+=$2} END {print sum+0}' "/proc/$vpp/smaps")
   echo "VPP HugeTLB resident=$resident KiB"
   [[ $wal_kb =~ ^[1-9][0-9]*$ ]] && (( resident > wal_kb )) || exit 1
 fi
 if [[ -z $xsk ]];then
   ctl gfw packet-idle on |grep -Fx "GFW AF_PACKET idle on"
 else
   echo "GFW transport=AF_XDP requested=zero-copy queues=$xsk"
 fi
 if grep -Eq 'libndpi|libhs\.|memif_plugin' "/proc/$vpp/maps";then exit 1;fi
 if [[ $lcp == 1 ]];then
   echo 'GFW engine=native DNS=GFW IPS=GFW NAT=off WireGuard=Linux routing=LCP'
 else
   echo 'GFW engine=native DNS=GFW IPS=GFW NAT=VPP'
 fi
else
 grep -iE 'mpm-algo|Hyperscan' /tmp/ips/suricata.log|head -3 || :
fi
result=0
if [[ $sample == 1 ]];then
 watch=("$vpp")
 if [[ $native == 0 ]];then watch+=("$ips");fi
 python3 -I /lab/load.py "${watch[@]}" "$agent" </dev/null >/tmp/gfw-load.jsonl 2>/tmp/gfw-load.err &
 load_pid=$!
fi
python3 -I /lab/direct.py || result=1
if [[ $profiles == 1 && $result == 0 ]];then
 ctl show gfw l7-hosts >host-shadow
 if [[ $cache == 1 ]];then
   # Replay uses only the ordered tuple and trace keys after WAL drain.
   ctl show gfw l7-cache >cache-shadow
 else
   /lab/l7.test -test.run '^TestVPPHostReference$' -test.v -test.timeout=30s || result=1
 fi
fi
if [[ $lcp == 1 ]];then routed_verify || result=1;fi
if [[ ${GFW_LAB_L7_COMPARE:-0} == 1 ]];then
 # The comparison process exits before load starts. No nDPI in the VPP graph.
 cc -Wall -Wextra -Werror -std=gnu11 -O2 -I/lab/src /lab/l7-replay.c -ldl -o /tmp/l7-replay
 ctl show gfw l7-controls | python3 -I /lab/l7-controls.py /tmp/l7-replay policy-l7 "$lcp" || result=1
 if grep -q libndpi "/proc/$vpp/maps";then exit 1;fi
fi
rate_trial() {
 local rc=0 helper
 if [[ $tx == 1 && $native == 0 ]];then
   # No changes to VPP, the IPS workers or the generator's affinity.
   # Once the sender has finished, lend its core to the WAL collector
   # and leave CPU 3 to NAT and the responder during the drain.
   taskset -apc "$collector" "$agent" >/dev/null || return 1
   exec 3> >(read -r event && [[ $event == sent ]] && taskset -apc 1,2 "$agent" >/dev/null)
   helper=$!
   export GFW_RATE_NOTIFY=1
 fi
 GFW_RATE_RX_CPU=$rx GFW_RATE_CPUS=$tx,$responder taskset -c 1-3 /tmp/rate "$1" "$2" || rc=1
 if [[ $tx == 1 && $native == 0 ]];then
   exec 3>&-
   wait "$helper" || rc=1
 fi
 return "$rc"
}
if [[ -n ${RATES:-} && $result == 0 ]];then
 cc -Wall -O3 -std=gnu11 -pthread /lab/rate.c -o /tmp/rate
 if [[ $native == 1 ]];then ctl clear runtime;fi
 started=$(cut -d' ' -f1 /proc/uptime)
 if [[ ${GFW_LAB_REMOTE:-0} == 1 ]];then
   # No external interface is attached to the lab. Only the short-lived
   # relay gets an already connected test socket through podman exec.
   printf '%s\n' $RATES >/tmp/external-list
   mv /tmp/external-list /tmp/external-ready
   echo 'External relay ready'
   for i in {1..1200};do
     [[ ! -e /tmp/external-done && ! -e /tmp/external-fail ]] || break
     kill -0 "$vpp" "$agent"
     if [[ $native == 0 ]];then kill -0 "$ips";fi
     sleep .5
   done
   [[ -e /tmp/external-done && ! -e /tmp/external-fail ]] || result=1
   # Unlike the local sampler this follows the relay's delivery checks.
   # It includes the drain and is not an instantaneous end-of-send value.
   if [[ $pair == 1 ]];then
     echo 'GFW WAL checkpoint=relay-finished'
     ctl show gfw wal stats
   fi
   if [[ -f /tmp/rate.log ]];then
     if [[ $native == 1 ]];then cat /tmp/relay-times;fi
     sed -E 's/ [qr]_by_flow=[0-9,]+//g' /tmp/rate.log
   fi
 else
  for param in $RATES;do
   rate_trial "${param%:*}" "${param#*:}" | tee -a /tmp/rate.log | sed -E 's/ [qr]_by_flow=[0-9,]+//g' || result=1
   if [[ $native == 1 && $result != 0 ]];then break;fi
   ip netns exec wan grep '^Udp:' /proc/net/snmp|tail -1
   ctl show gfw wal stats
   if [[ $native == 0 ]];then ctl show gfw ips-credit;fi
   tail -1 /tmp/audit |cut -c1-210
   sleep 3
  done
 fi
fi
sleep 2
if [[ $sample == 1 ]];then
 for dev in lanp wanp;do
   echo "Linux veth $dev"
   ip -s link show dev "$dev"
 done
 if [[ -r /sys/fs/cgroup/memory.peak ]];then
   echo "Engine container peak bytes $(</sys/fs/cgroup/memory.peak)"
 fi
fi
ctl show interface | tee interfaces
if [[ $native == 0 ]];then
for n in 0 1;do
 ctl show hardware-interfaces "memif$((n+1))/$n" | tee "rings$n" | grep -E 'ring [0-9]+|packets sent:|packets received:|no tx slot:'
done
du -h /tmp/ips/*|head -10
fi
ctl show gfw audit contention
ctl show gfw l7 waits
# Preserve the original failure, but still audit the samples that reached
# VPP when the external generator missed a packet before the relay.
if [[ ${GFW_LAB_L7_COMPARE:-0} == 1 && $lcp == 0 && ( $result == 0 || ${GFW_LAB_REMOTE:-0} == 1 ) ]];then
 ctl show gfw l7-controls | LC_ALL=C sort -n | /tmp/l7-replay policy-l7 rate >l7-rate.tsv || result=1
fi
if [[ $tx_worker != off ]];then
 ctl show gfw tx-worker |tee tx-stats
 awk -F '[ =]' -v mode="$tx_worker" '/^GFW TX ports=/ {if ($4==mode && $6>0 && $6==$8 && $10=="0") ok++}
 END {exit ok!=1}' tx-stats
 if [[ $pair == 1 ]];then
   grep -Eq "^GFW dispatch ports=$tx_worker frames=[1-9][0-9]* peak=[1-9][0-9]* enqueue_ns=[1-9][0-9]* longest_ns=[1-9][0-9]*$" tx-stats
   if [[ $tx_ring == 1 ]];then
     awk -F '[ =]' '/^GFW TX ports=/{n=$6}
       /^GFW buffer-ring capacity=/ {if ($4>=256 && $6==n && $8==n && n>0) ok++}
       END {exit ok!=1}' tx-stats
   fi
 fi
fi
if [[ $native == 1 ]];then
 if [[ ${GFW_LAB_INDEX:-0} == 1 ]];then
   ctl show gfw native-index |tee index-stats
   tls_counts='matched=2 alerts=3 multiple=1'
   if [[ $host_rev != 215 ]];then tls_counts='matched=4 alerts=6 multiple=2';fi
   names=$((4+7*profiles+extra_names))
   ech=$((1+profiles+defaults))
   other=$((4+8*profiles+extra_names+4*defaults))
   if [[ ${GFW_LAB_HOST:-0} != 0 ]];then
     host_counts='matched=2 alerts=3 multiple=1'
     if [[ $GFW_LAB_HOST == 8 ]];then host_counts='matched=3 alerts=5 multiple=2';fi
     if [[ ${GFW_LAB_URI:-0} == 1 ]];then
       if [[ ${GFW_LAB_TCP_WEB:-0} == 1 ]];then
         if [[ ${GFW_LAB_FLOWBITS:-0} == 1 ]];then
           grep -Eq '^GFW Flowbits bits=[1-9][0-9]* setters=[1-9][0-9]* readers=[0-9]+ sets=0 alerts=0 deferred=0 incomplete=0$' index-stats
         fi
         grep -Eq '^GFW TCP web indexed=[1-9][0-9]* window=2560 scanned=[0-9]+ bytes=[0-9]+ replays=[0-9]+ alerts=0 overlap=0 deferred=0$' index-stats
       fi
       grep -Eq '^GFW URI indexed=[1-9][0-9]* unsupported=[0-9]+ checked=[1-9][0-9]* skipped=0 matched=3 alerts=5 overlap=1$' index-stats
     fi
     grep -Eq "^GFW Host version=$GFW_LAB_HOST indexed=[1-9][0-9]* unsupported=[0-9]+ names=$((names+3*defaults)) $host_counts omitted=0 incomplete=0 invalid=0 limited=0 no_name=$((profiles+defaults)) other=0 extra=$((20*cache+4*defaults))$" index-stats
   fi
   if [[ ${GFW_LAB_TLS:-0} == 1 ]];then
     grep -Eq "^GFW TLS indexed=[1-9][0-9]* unsupported=[0-9]+ names=$((names+2*defaults)) $tls_counts omitted=0 tcp_errors=0 incomplete=0 invalid=0 limited=0 ech=$ech no_name=$((1+defaults)) other=$other$" index-stats
   fi
   rate_hits='[1-9][0-9]*'
   if [[ $lcp == 1 ]];then rate_hits=0;fi
   grep -Eq "^GFW regex sid=4000000102 hits=$rate_hits states=[0-9]+ classes=[0-9]+$" index-stats
   grep -Eq '^GFW regex sid=4000000103 hits=2 states=[0-9]+ classes=[0-9]+$' index-stats
   grep -Eq '^GFW regex sid=4000000104 hits=0 states=[0-9]+ classes=[0-9]+$' index-stats
   entries=4;files=1;objects=1;chunks=0;bytes=4096
   if [[ ${GFW_LAB_HTTP_CAPTURE:-0} == 1 ]];then
     entries=5;files=3;objects=4;chunks=2;bytes=200704
   fi
   grep -Eq "^GFW MPM literals=2 dns_shadow=[1-9][0-9]{4,} unsupported=[0-9]+ states=[0-9]+ ioc=$entries fallbacks=0$" index-stats
   grep -Fxq 'GFW DNS shadow hits=4 multiple=2' index-stats
   grep -Eq "^GFW IOC dns=[0-9]+ candidates=2 sid=4000000101 domains=2 ip=1 files=$files objects=$objects incomplete=0 invalid=0$" index-stats
   grep -Eq "^GFW HTTP completed=$objects chunked=$chunks bytes=$bytes reordered=[0-9]+ repeated=[0-9]+ conflicts=0 pending=0$" index-stats
 fi
 ctl show runtime
 ctl show gfw shadow |tee shadow-stats
else
if [[ ${GFW_LAB_SHADOW:-0} == 1 ]];then
 ctl show gfw shadow-log |grep -Fx "GFW shadow hs capture 0 overflow 0 fallbacks 0 sha256 $(sha256sum policy-shadow | cut -d' ' -f1)"
 ctl show gfw shadow |tee shadow-stats
fi
ctl show gfw ips-credit | tee credit-stats
ctl show gfw ips-state | tee state-stats
cp ips.credits credit-snapshot
fi
ctl show errors |tee errors |tail -26
if [[ $native == 1 ]] && grep -Fq 'congestion drop' errors;then result=1;fi
polls=300
if [[ $audit_test == TestNativeWAL ]];then polls=1000;fi
for ((i=1;i<=polls;i++)); do
 ctl show gfw wal stats >stats
 if grep -q 'pending 0 ' stats;then break;fi
 if [[ $audit_test == TestNativeWAL && $((i%40)) == 0 ]];then ctl show gfw wal direct;fi
 sleep .1
done
cat stats
if [[ -f /lab/require-wal-stall ]];then
 ctl show gfw test-stall | tee /tmp/gfw-stall-stats
 grep -q '^GFW WAL test-stall ' /tmp/gfw-stall-stats || result=1
fi
if [[ $audit_test == TestNativeWAL ]];then
 ctl show gfw wal timing
 if [[ ${GFW_LAB_DELIVERY:-off} != off ]];then
   # Only collect after drain, so pages are immutable and include both lanes.
   grep -q 'pending 0 ' stats || exit 1
   blocks=1
   for ((offset=0;offset<blocks;offset+=128));do
     page=$(ctl show gfw wal timeline "$offset")
     if ((offset==0));then
       blocks=$(sed -nE 's/^GFW drain .* segments=([0-9]+) limit=65536$/\1/p' <<<"$page")
       [[ $blocks =~ ^[1-9][0-9]{0,4}$ ]] && ((blocks<=65536)) || { echo "Incomplete WAL timeline ($blocks)" >&2;exit 1; }
     fi
     end=$((offset+128<blocks ? offset+128 : blocks))
     grep -Fxq "GFW page begin=$offset end=$end" <<<"$page"
     [[ $(grep -c '^GFW segment ' <<<"$page") == $((end-offset)) ]]
     printf '%s\n' "$page"
   done
 fi
fi
if [[ $native == 1 ]];then ctl show gfw wal buffers;fi
grep -q 'pending 0 lost 0 uncertain 0 errors 0 ' stats || result=1
if [[ $native == 0 ]];then
kill -INT "$ips"
wait "$ips"
if grep -Ei 'EAL: Error|invalid memory|^E: ' /tmp/suri; then result=1;fi
for n in 0 1;do
 [[ $(grep -c "net_memif$n: DPDK port $n stopped and closed" /tmp/suri) == 1 ]] || result=1
done
grep 'stopped and closed' /tmp/suri || result=1
ips=
grep -E '^(decoder.pkts|ips\.|capture\.)' /tmp/ips/stats.log|tail -12 || :
grep -oE '1:100200[12]:1' /tmp/ips/fast.log|sort|uniq -c || :
fi
if [[ $pair == 1 ]];then ctl show gfw pair | tee pair-stats;fi
touch /tmp/direct-stop
wait "$agent" || result=1
agent=
if [[ -f /lab/require-wal-stall ]];then
 [[ $(grep -c 'direct hold tag=' /tmp/audit) == 1 ]] || result=1
fi
sed -nE 's/.*direct (rows=.*) workers=.*/Collector \1/p;s/.*direct (drained .*)/Collector \1/p' /tmp/audit
if [[ -n ${started:-} ]];then
 awk -v t="$started" '{printf "ClickHouse load_and_verify_s=%.2f\n",$1-t}' /proc/uptime
fi
awk '/direct rows=/ {for (i=1;i<=NF;i++) if ($i ~ /^wal=/) {
    split($i,f,"="); if(f[2]+0>peak) peak=f[2]+0
}} END{printf "Collector sampled_peak_wal_rows=%d\n",peak}' /tmp/audit
grep -E 'TLS receipts|HTTP receipts|GFW direct rows=|direct committed|direct reconciled|direct identity|direct DNS|direct rate|direct shadow|direct unexpected|direct missing|paired inspection|direct decisions|mismatch' /tmp/audit | cut -c1-720 || result=1
if [[ ${GFW_LAB_L7_COMPARE:-0} == 1 ]];then
 grep 'direct L7 receipts serials=1..5' /tmp/audit || result=1
 if [[ $cache == 1 ]];then
   grep -q 'direct decisions v1 rows=' /tmp/audit || result=1
   grep -E 'cache receipts frames=|Linux nDPI host reference|Linux replay order=' /tmp/audit || result=1
   if [[ $defaults == 1 ]];then grep 'default receipts frames=' /tmp/audit || result=1;fi
 fi
 if [[ $profiles == 1 ]];then grep "host shadow receipts revision=$host_rev " /tmp/audit || result=1;fi
 if [[ $lcp == 0 ]];then grep 'direct L7 rate flows=64 matched=128' /tmp/audit || result=1;fi
fi
if [[ ${GFW_LAB_HTTP_CAPTURE:-0} == 1 ]];then
 [[ $(grep -c 'HTTP receipts .*missing=0 unexpected=0' /tmp/audit) == 1 ]] || result=1
 if [[ ${GFW_LAB_URI:-0} == 1 ]];then
   grep 'URI receipts .*missing=0 unexpected=0' /tmp/audit || result=1
 fi
fi
if [[ $sample == 1 ]];then
 if [[ ${GFW_LAB_IDENTITY:-0} == 1 ]];then
   [[ $(grep -c 'direct identity .*duplicates=0 missing=0 unexpected=0' /tmp/audit) == 1 ]] || result=1
 fi
 [[ $(grep -c 'direct shadow matched' /tmp/audit) == 2 ]] || result=1
fi
if [[ $native == 1 ]];then
 python3 -I - <<'END_NATIVE'
from pathlib import Path
import re, os
def require(test, name):
    if not test:
        raise SystemExit('Native validation failed: '+name)
text = Path('/tmp/audit').read_text()
m = re.search(r'direct reconciled (\d+) unique VPP IDs, lan=(\d+) wan=(\d+) egress=(\d+) deny=(\d+)', text)
require(m, 'audit')
n, lan, wan, permitted, denied = map(int,m.groups())
acked = int(re.search(r'acked (\d+)', Path('stats').read_text())[1])
rx = {name:int(value) for name, value in re.findall(
    r'^(host-lanp|host-wanp)\s+.*rx packets\s+(\d+)', Path('interfaces').read_text(), re.M)}
expected_drops = 9693 + int(os.getenv("GFW_LAB_LCP") == "1")
require(n == acked and n == permitted+denied and denied == expected_drops and lan == rx['host-wanp'] and wan == rx['host-lanp'], 'ingress, policy or WAL')
stats = Path('shadow-stats').read_text().splitlines()
require(len(stats) == 7, 'signature count')
for i,name in enumerate(('wan','lan')):
    for j,sid in enumerate((1002001,1002002)):
        require(stats[2+i*3+j] == f'GFW shadow {name} sid {sid} action drop hits {int(i==j)}', 'signature hits')
print(f'native checked input={n} deny={denied} egress={permitted} ips_drop=2')
END_NATIVE
 exit "$result"
fi
# Reject a run with missing IPS packets even if the VPP audit is complete.
# VPP sees packets before the Suricata drop, in both directions.
python3 -I - "$queues" <<'PY'
import os, re, struct, sys
from pathlib import Path
def require(ok, message):
    if not ok:
        raise SystemExit(message)
def rings(port, direction, key):
    text = Path(f'rings{port}').read_text()
    chunks = re.split(r'(master-to-slave|slave-to-master) ring (\d+)\s', text)
    counters = {}
    for mode, q, body in zip(chunks[1::3],chunks[2::3],chunks[3::3]):
        if mode == direction:
            require(int(q) not in counters, 'duplicate memif queue')
            counters[int(q)] = int(re.search(rf'\b{key}: (\d+)',body)[1])
    require(set(counters) == set(range(int(sys.argv[1]))), 'wrong memif queues')
    return [counters[i] for i in range(len(counters))]
queue_errors = []
words = struct.unpack('=512Q', Path('credit-snapshot').read_bytes())
require(words[224] == 2, 'missing IPS credit protocol v2')
ports = Path('credit-stats').read_text().splitlines()
require(len(ports) == 2, 'missing IPS credit monitor')
state = Path('state-stats').read_text().splitlines()
require(len(state) == 2, 'missing per-side IPS return state')
for side, name in enumerate(('WAN','LAN')):
    sent = rings(side, 'master-to-slave','packets sent')
    returned = rings(1-side, 'slave-to-master','packets received')
    misses = rings(side, 'master-to-slave','no tx slot')
    print(f'IPS to {name} sent={sent} returned={returned} no_slot={misses}')
    require(state[side] == f'GFW IPS return {name.lower()} seen {sum(returned)} invalid 0',
            f'unverified post-IPS state to {name}')
    if os.getenv("GFW_LAB_SHADOW") == "1":
        lines = Path('shadow-stats').read_text().splitlines()
        observed = re.fullmatch(rf'GFW shadow {name.lower()} checked (\d+) skipped (\d+) would-drop 1',
                                lines[1+side*3])
        require(len(lines) == 7 and observed and sum(map(int,observed.groups())) == sum(sent),
                f'shadow count to {name}')
        for i, sid in enumerate((1002001, 1002002)):
            require(lines[2+side*3+i] == f'GFW shadow {name.lower()} sid {sid} action drop hits {int(i==side)}',
                    f'shadow SID {sid} to {name}')
    stats = ports[side].split()[2:]
    counters = dict(zip(stats[::2], map(int, stats[1::2])))
    if (counters['port'] != side or counters['issued'] != sum(sent) or
        counters['consumed'] != sum(sent) or counters['completed'] != sum(sent) or counters['peak'] >= 8192 or
        counters['fault'] or counters['paused']):
        queue_errors.append(f'credit discrepancy to {name}')
    for q, packets in enumerate(sent):
        i = side * 16 + q
        tx, calls = words[i+128], words[i+160]
        print(f'DPDK port={side} queue={q} rx={words[i]} retries={words[i+64]} failed={words[i+96]} tx={tx} calls={calls} blocked={words[i+192]}')
        if words[i] != packets or words[i+32] != 1 or words[i+96]:
            queue_errors.append(f'DPDK RX/TX discrepancy to {name} queue {q}')
        if tx != returned[q] or tx + words[i+192] != packets or not (0 < calls <= tx + words[i+64]):
            queue_errors.append(f'DPDK TX to memif discrepancy to {name} queue {q}')
    if any(misses):
        queue_errors.append(f'no free memif slot to {name}')
    # One IPS marker in each direction, inspected on its own queue.
    if not all(returned) or sorted(a-b for a,b in zip(sent,returned)) != [0]*(len(sent)-1)+[1]:
        queue_errors.append(f'IPS queue discrepancy to {name}')
require(not queue_errors, ', '.join(queue_errors))
report = re.search(
    r'direct reconciled (\d+) unique VPP IDs, lan=(\d+) wan=(\d+) egress=(\d+) deny=(\d+)',
    Path('/tmp/audit').read_text())
require(report, 'incomplete audit or discrepancies with the send ledger')
n, lan, wan, permitted, denied = map(int, report.groups())
acked = int(re.search(r'acked (\d+)', Path('stats').read_text())[1])
rx = {name:int(value) for name, value in re.findall(
    r'^(host-lanp|host-wanp|memif1/0|memif2/1)\s+.*rx packets\s+(\d+)', Path('interfaces').read_text(), re.M)}
require(n == acked and denied == 9691 and lan == rx['host-wanp'] and wan == rx['host-lanp'], 'unexpected VPP verdicts or ingress count')
totals = {}
for line in Path('/tmp/ips/stats.log').read_text().splitlines():
    fields = [f.strip() for f in line.split('|')]
    if len(fields) == 3 and fields[1] == 'Total' and fields[2].isdigit():
        totals[fields[0]] = int(fields[2])
for sid in (1002001, 1002002):
    require(Path('/tmp/ips/fast.log').read_text().count(f'1:{sid}:1') == 1, f'missing or duplicate IPS marker {sid}')
require(totals['ips.blocked'] == 2, 'IPS drops')
require(permitted == totals['decoder.pkts'] == totals['ips.accepted']+2, 'VPP -> IPS discrepancy')
require(totals['ips.accepted'] == rx['memif1/0'] + rx['memif2/1'], 'IPS -> VPP discrepancy')
print(f'checked input={n} deny={denied} ips={permitted} blocked=2 returned={permitted-2}')
PY
exit "$result"

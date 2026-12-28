#!/bin/sh
# Disposable lab only. VPP runs on CPU 0, Suricata on CPUs 1 and 2.
set -eu
[ "${GFW_FAST_LAB:-}" = 1 ] || exit 2
test -f /run/gfw-fast-lab
test ! -e /run/gfw-fast/active
test ! -e /run/bench.ready
agent=${1:-/usr/sbin/gfw-agent}
suite=$(dirname "$0")
tmp=$(mktemp -d)
cleanup(){
 result=$?
 for pid in ${nd:-} ${su:-} ${dp:-};do kill -INT "$pid" 2>/dev/null || true;done
 if [ -n "${server:-}" ];then kill -TERM "$server" 2>/dev/null || true;fi
 wait || true
 if [ "$result" != 0 ];then tail -n 10 "$tmp"/*.log >&2 || true;fi
 rm -f /run/bench.ready
 rm -rf "$tmp"
}
trap cleanup EXIT
profile=$tmp/mixed.json
python3 -I - "$suite/profile.json" >"$profile" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    profile = json.load(f)
fw = profile["policy"]
fw["nat"] = [dict(id="nat1", name="Outbound", enabled=True, type="masquerade",
                  source_zone="lan", destination_zone="wan", protocol="any")]
fw["rules"].append(dict(fw["rules"][0], id="load", name="TCP load", protocol="tcp", destination_port=8443))
print(json.dumps(profile))
PY
"$agent" dataplane sensor "$profile" 1 2 >"$tmp/sensor.yaml"
"$agent" dataplane run "$profile" 60 >"$tmp/vpp.log" 2>&1 & dp=$!
for i in $(seq 1 50);do [ ! -e /run/gfw-fast/trial ] || break; sleep .2;done
test -s /run/gfw-fast/trial
for ns in gfw-left gfw-right;do ip -n "$ns" neigh flush all >/dev/null;done
ip netns exec gfw-left ping -c 3 -i .2 -W 1 198.51.100.2 >/dev/null
cat >"$tmp/fast.rules" <<'RULES'
alert icmp any any -> any any (msg:"GFW mirror"; itype:8; sid:100001; rev:1;)
alert tcp any any -> any 8443 (msg:"GFW load"; flags:S; sid:100002; rev:1;)
RULES
ip netns exec gfw-fast "$agent" dataplane ndpi >"$tmp/ndpi.log" 2>"$tmp/mirror.log" & nd=$!
ip netns exec gfw-fast suricata -c /etc/suricata/suricata.yaml --include "$tmp/sensor.yaml" --dpdk --set unix-command.enabled=no -l "$tmp" -S "$tmp/fast.rules" >"$tmp/ids.log" 2>&1 & su=$!
sleep 2
kill -0 "$su" "$nd"
ip netns exec gfw-left ping -c 4 -i .2 -W 1 198.51.100.2
ip netns exec gfw-right python3 -I "$suite/bench.py" server 198.51.100.1 & server=$!
for i in $(seq 1 30);do test ! -f /run/bench.ready || break;sleep .1;done
test -f /run/bench.ready
ip netns exec gfw-left python3 -I "$suite/bench.py" client af-xdp-nat-mirror
wait "$server"
server=
sleep 3
kill -INT "$su" "$nd"
wait "$su"
wait "$nd"
nd= su=
tail -n 1 "$tmp/mirror.log"
grep -m1 '"App":"ICMP"' "$tmp/ndpi.log"
grep -m1 'GFW mirror' "$tmp/fast.log"
grep -m1 'GFW load' "$tmp/fast.log"
grep 'net_af_packet0: packets:' "$tmp/ids.log"
python3 -I - "$tmp" <<'PY'
import pathlib, re, sys
d = pathlib.Path(sys.argv[1])
stats = (d/"mirror.log").read_text().splitlines()[-1]
m = re.search(r"IPv4 packets=(\d+) read=(\d+) drops=(\d+)", stats)
if not m or int(m[1]) < 1000 or m[1] != m[2] or int(m[3]):
    raise SystemExit("nDPI mirror incomplete")
if not re.search(r"net_af_packet0: packets: [1-9]\d{3,}, drops: 0 ", (d/"ids.log").read_text()):
    raise SystemExit("Suricata mirror incomplete")
PY
"$agent" dataplane stop "$(cat /run/gfw-fast/trial)"
wait "$dp"
dp=

#!/bin/sh
# Only inside a throwaway Linux lab, after setup.sh. The profile uses CPU 0.
set -eu
[ "${GFW_FAST_LAB:-}" = 1 ] || exit 2
test -f /run/gfw-fast-lab
test ! -e /run/gfw-fast/active
agent=${1:-/usr/sbin/gfw-agent}
profile=$(dirname "$0")/profile.json
tmp=$(mktemp -d)
cleanup(){
 for pid in ${nd:-} ${su:-} ${dp:-};do kill -INT "$pid" 2>/dev/null || true;done
 wait || true
 rm -rf "$tmp"
}
trap cleanup EXIT
"$agent" dataplane sensor "$profile" 1 2 >"$tmp/sensor.yaml"
"$agent" dataplane run "$profile" 30 >"$tmp/vpp.log" 2>&1 & dp=$!
for i in $(seq 1 50);do [ ! -e /run/gfw-fast/trial ] || break; sleep .2;done
test -s /run/gfw-fast/trial || { tail "$tmp/vpp.log";exit 1; }
ip netns exec gfw-left ping -c 3 -i .2 -W 1 198.51.100.2 >/dev/null
echo 'alert icmp any any -> any any (msg:"GFW mirror"; itype:8; sid:100001; rev:1;)' > "$tmp/fast.rules"
ip netns exec gfw-fast "$agent" dataplane ndpi >"$tmp/ndpi.log" & nd=$!
ip netns exec gfw-fast suricata -c /etc/suricata/suricata.yaml --include "$tmp/sensor.yaml" --dpdk -l "$tmp" -S "$tmp/fast.rules" >"$tmp/ids.log" 2>&1 & su=$!
sleep 2
ip netns exec gfw-left ping -c 4 -i .2 -W 1 198.51.100.2
sleep 1
kill -INT "$su" "$nd"
wait "$su"
wait "$nd"
nd= su=
grep -m1 '"App":"ICMP"' "$tmp/ndpi.log"
grep -m1 'GFW mirror' "$tmp/fast.log"
grep 'net_af_packet0: packets:' "$tmp/ids.log"

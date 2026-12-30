#!/bin/bash
set -euo pipefail
if [ "${1:-}" != inside ];then
 cd "$(dirname "$0")/../../.."
 lab=$(mktemp -d)
 trap 'rm -rf "$lab"' EXIT
 cp scripts/qualification/dataplane/fabric.{py,sh} "$lab/"
 cp "${GFW_VPP_AUDIT_PLUGIN:?}" "$lab/gfw_audit_plugin.so"
 arch=$(docker image inspect "${GFW_AUDIT_IMAGE:?}" --format '{{.Architecture}}')
 GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$lab/test" ./internal/dataplane
 docker run --rm --network none --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
  -e GFW_FABRIC_TEST=isolated -v "$lab:/lab:ro" --entrypoint /lab/test "$GFW_AUDIT_IMAGE" -test.run '^(TestReturnGuardWithTranslation|TestFabricParity|TestRXPlacement|TestLivePins)$' -test.v
 exit
fi
test "$GFW_FABRIC_TEST" = isolated && test "$PPID" = 1 && test -z "$(ip route)"
mkdir -m 700 /run/gfw-fast
cp /lab/gfw_audit_plugin.so "$(dirname "$(find /usr/lib -name acl_plugin.so -print -quit)")/"
cat >/tmp/vpp.conf <<'CONF'
unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
cpu { main-core 1 corelist-workers 2,3 }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable } plugin acl_plugin.so { enable } }
buffers { buffers-per-numa 8192 page-size default }
CONF
nft -f - <<'NFT'
table inet gfw {
 chain packet_audit {
 type filter hook forward priority -5; policy drop;
 counter queue to 43150
 }
}
NFT
nft -j list chain inet gfw packet_audit
for i in 0 1;do
 n=$((i+1));other=$((3-n));ns=a; if [ "$i" = 1 ];then ns=b;fi
 ip netns add "$ns"
 ip link add "fast$i" type veth peer name eth0 netns "$ns"
 ip link set "fast$i" up promisc on
 ip -n "$ns" link set eth0 address "02:00:00:00:01:0$n" up
 ip -n "$ns" addr add "192.0.2.$n/24" dev eth0
 ip -n "$ns" addr add "2001:db8::$n/64" dev eth0 nodad
 for peer in "192.0.2.$other" "2001:db8::$other";do
  ip -n "$ns" neigh replace "$peer" lladdr "02:00:00:00:01:0$other" nud permanent dev eth0
 done
 ip netns exec "$ns" ethtool -K eth0 tx off >/dev/null
done
ip netns exec a nft -f /tmp/check.nft
ip netns exec b python3 -I /lab/fabric.py server </dev/null >/tmp/server.log 2>&1 &

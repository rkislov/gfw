#!/bin/sh
# Two listening sockets distinguish filtering by ACL from a closed port.
set -eu
[ "${GFW_FAST_LAB:-}" = 1 ] && test -f /run/gfw-fast-lab || exit 2
test ! -e /run/gfw-fast/active
agent=${1:-/usr/sbin/gfw-agent}
tmp=$(mktemp -d)
cleanup(){
    for pid in ${dp:-} ${server:-}; do kill -TERM "$pid" 2>/dev/null || true;done
    wait || true
    rm -rf "$tmp"
}
trap cleanup EXIT
ip netns exec gfw-right python3 - "$tmp/ready" <<'PY' &
import select, socket, sys, pathlib
listeners = [socket.create_server(("198.51.100.2", port)) for port in (443,8080)]
pathlib.Path(sys.argv[1]).touch()
while True:
    for listener in select.select(listeners, [], [])[0]:
        with listener.accept()[0] as client:
            client.sendall(b"gfw-test")
PY
server=$!
for engine in af-xdp af-packet; do
    python3 - "$(dirname "$0")/profile.json" "$engine" >"$tmp/test.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    profile = json.load(f)
profile.update(engine=sys.argv[2], mirror=False)
fw = profile["policy"]
fw["address_groups"] = [dict(id="clients",name="Clients",family="ipv4",networks=["192.0.2.0/24"])]
fw["service_groups"] = [dict(id="https",name="HTTPS",protocol="tcp",ports=["443","8443"])]
fw["rules"][0].update(id="web",protocol="any",source_group="clients",service="https")
print(json.dumps(profile))
PY
    "$agent" dataplane run "$tmp/test.json" 30 >"$tmp/vpp.log" 2>&1 & dp=$!
    for i in $(seq 1 50);do [ ! -e /run/gfw-fast/trial ] || break; sleep .2;done
    test -s /run/gfw-fast/trial || { tail "$tmp/vpp.log";exit 1; }
    test -e "$tmp/ready"
    for ns in gfw-left gfw-right;do ip -n "$ns" neigh flush all >/dev/null;done
    ip netns exec gfw-left python3 - <<'PY'
import socket
with socket.create_connection(("198.51.100.2",443),timeout=4) as client:
    assert client.recv(8, socket.MSG_WAITALL) == b"gfw-test"
try:
    socket.create_connection(("198.51.100.2",8080), timeout=1)
except TimeoutError:
    pass
else:
    raise SystemExit("unexpected traffic to TCP/8080")
PY
    echo "$engine PASS TCP/443, DROP TCP/8080"
    "$agent" dataplane stop "$(cat /run/gfw-fast/trial)"
    wait "$dp"
    dp=
done

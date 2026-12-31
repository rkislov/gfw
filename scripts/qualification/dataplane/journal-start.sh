#!/bin/bash
# Only run from audit-compare.sh inside a fresh, offline container.
set -euo pipefail
test "${GFW_AUDIT_LAB:-}" = isolated
test "$(ls /sys/class/net)" = lo
test -x /lab/gfw-agent
test ! -e /var/lib/gfw-agent/traffic
test ! -e /run/gfw-audit/control.sock
IFS=, read -ra workers <<< "$GFW_AUDIT_CPUS"
test "${#workers[@]}" = 4
pair="${workers[0]},${workers[1]}"
mkdir -p /run/gfw-agent /var/lib/gfw-agent
export GFW_AUDIT_QUEUES_PER_CPU=1 GFW_PACKET_WAL=segments GFW_VPP_AUDIT=1
check_journal_start() {
  GFW_AUDIT_CPUS="$1" /lab/gfw-agent audit &
  pid=$!
  for i in {1..120}; do
    test ! -S /run/gfw-audit/control.sock || break
    kill -0 "$pid"
    sleep .1
  done
  python3 -I - "$2" "$3" <<'PY'
import http.client
import json
import socket
import sys

def get(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect('/run/gfw-audit/control.sock')
        conn = http.client.HTTPConnection('localhost')
        conn.sock = sock
        conn.request('GET', path)
        response = conn.getresponse()
        assert response.status == 200, response.status
        return json.load(response)

target, active = map(int, sys.argv[1:])
state = get('/control/state')
audit = state['audit']
assert state['target_queues'] == target and audit['queues'] == active, state
assert audit['ready'] and not audit.get('reloadable')
with open('/proc/net/netfilter/nfnetlink_queue') as src:
    queues = sorted(int(line.split()[0]) for line in src)
assert queues == list(range(43150, 43150 + active)), queues
# Both output WALs stay readable after shrinking, even in two-queue mode.
journals = get('/v1/traffic/status')['journals']
assert len(journals) == active + 2
print('target', target, 'active', active, 'netlink', queues, 'secondary WALs', len(journals))
PY
  kill -TERM "$pid"
  wait "$pid"
}
check_journal_start "$GFW_AUDIT_CPUS" 4 4
nft -f - <<'NFT'
table inet gfw {
 chain packet_audit {
  type filter hook forward priority -5; policy drop;
  counter queue to symhash mod 4 offset 43150
 }
}
NFT
check_journal_start "$pair" 2 4
nft flush chain inet gfw packet_audit
nft add rule inet gfw packet_audit counter queue to symhash mod 2 offset 43150
check_journal_start "$pair" 2 2

#!/bin/bash
# Entry point for the private test container. Never start in the host namespace.
set -euo pipefail
[[ $$ == 1 && $EUID == 0 && ${GFW_SHADOW_TEST:-} == private-container ]]
[[ $(ls /sys/class/net) == lo && ! -e /run/gfw-fast ]]
umask 077
mkdir -p -m700 /run/gfw-agent /run/gfw-fast /var/lib/gfw-gateway
cd /run/gfw-fast
cp /stage/gfw_audit_plugin.so /usr/lib/x86_64-linux-gnu/vpp_plugins/
cat > shadow.conf <<'CONF'
unix { nodaemon cli-listen /run/gfw-fast/cli.sock runtime-dir /run/gfw-fast }
cpu { main-core 1 corelist-workers 2,3 }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }
buffers { buffers-per-numa 8192 page-size default }
CONF
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -n ${vpp:-} ]]; then
    kill -TERM "$vpp" 2>/dev/null || :
    wait "$vpp" || :
  fi
  kill -TERM "$agent" 2>/dev/null || :
  wait "$agent" || rc=1
  if ((rc)) && [[ -f vpp.log ]]; then tail -20 vpp.log; fi
  exit "$rc"
}
GOMAXPROCS=2 /stage/collector &
agent=$!
trap cleanup EXIT
for n in {1..120}; do
  if [[ -s collector.ready ]]; then break; fi
  kill -0 "$agent"
  sleep .3
done
test -s collector.ready
runner=/stage/shadow-live.py
if [[ ${GFW_SHADOW_ENGINE:-plain} != plain ]]; then runner=/stage/shadow-inline.py; fi
if [[ ${1:-} == replay ]]; then
  python3 -I "$runner" replay
  exit
fi
vpp -c "$PWD/shadow.conf" >vpp.log 2>&1 &
vpp=$!
for n in {1..120}; do
  if [[ -S cli.sock ]]; then break; fi
  kill -0 "$vpp"
  sleep .05
done
vppctl -s "$PWD/cli.sock" show version
python3 -I "$runner"
if [[ ${GFW_SHADOW_RECOVER:-} == 1 ]]; then
  # Crash only this child in the disposable PID namespace, after the test
  # has seen the full WAL and zero ClickHouse confirmations.
  [[ -s /sync/expected && -e /sync/paused ]]
  kill -KILL "$agent"
  wait "$agent" || [[ $? == 137 ]]
  trap - EXIT
  kill -TERM "$vpp"
  wait "$vpp" || :
  ip link del lanp
  ip link del wanp
  if [[ $runner == /stage/shadow-inline.py ]]; then
    ip link del towan
    ip link del tolan
  fi
fi

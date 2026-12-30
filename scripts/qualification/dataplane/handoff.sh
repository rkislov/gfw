#!/bin/bash
# Called only from the isolated Linux path in audit.sh.
set -euo pipefail
test "${GFW_AUDIT_LAB:-}" = isolated && test -z "$(ip route show default)"
test -e /run/netns/lan && test -e /run/netns/wan
install -m 755 /lab/gfw-agent /usr/sbin/gfw-agent
nft -f - <<'NFT'
table inet gfw {
 comment "gfw-managed-v1"
 chain packet_audit {
  type filter hook forward priority -5; policy drop;
  counter queue to 43150
 }
 chain check {
  type filter hook forward priority 0; policy drop;
  udp dport 9997 counter drop comment "gfw:hot-a"
  ct direction original udp dport 9998 counter log prefix "gfw:1:forward:accept:swap" group 43014 snaplen 128 accept
  ct direction reply udp sport 9998 counter log prefix "gfw:1:forward:reply:swap" group 43014 snaplen 128 accept
 }
}
NFT
/usr/sbin/gfw-agent audit & pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in {1..120};do test ! -S /run/gfw-audit/control.sock || break; kill -0 "$pid";sleep .05;done
port(){ awk '$1==43150 {print $2}' /proc/net/netfilter/nfnetlink_queue; }
mask(){ grep ^Cpus_allowed_list: /proc/"$pid"/status; }
initial=$(mask)
owner=$(port)
test -n "$owner"
ip netns exec wan python3 -I - <<'PY' &
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(60)
s.bind(('198.51.100.2',9998))
for i in range(1200):
    data,addr=s.recvfrom(1024)
    s.sendto(data,addr)
PY
peer=$!
sleep .2
ip netns exec lan python3 -I - <<'PY' &
import os,socket,time,threading
delay=.015 if os.path.isfile("/lab/recover.test") else .002
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(60)
s.connect(('198.51.100.2',9998))
def send():
    for i in range(1200):
        # Bound progress by completed recoveries on slower CI hosts. Keep
        # 200 real probes for the three exec handoffs regardless of load.
        if i and i%100==0 and i<=1000 and os.path.isfile("/lab/recover.test"):
            end=time.monotonic()+50
            while not os.path.exists(f"/tmp/recovered-{i//10}"):
                assert time.monotonic()<end
                time.sleep(.01)
        s.send(i.to_bytes(4,'big'))
        time.sleep(delay)
th=threading.Thread(target=send)
th.start()
rx=set()
try:
    for _ in range(1200):
        rx.add(int.from_bytes(s.recv(4),'big'))
finally:
    th.join()
    print("echoes",len(rx),flush=True)
assert rx==set(range(1200))
PY
client=$!
if [ -x /lab/recover.test ];then
 for i in {1..100}; do
  kill -0 "$client"
  GFW_PHASE=hot-recovery /lab/recover.test -test.run '^TestHotRecoveryLinux$' >/tmp/recover.log || { cat /tmp/recover.log;exit 1; }
  grep -Fxq PASS /tmp/recover.log
  if ((i%10==0)); then touch "/tmp/recovered-$i";fi
  test "$owner" = "$(port)"
 done
 echo '100 policy recoveries during forwarding'
 echo '100 atomic filter changes during forwarding'
fi
for i in {1..3};do
 sleep .35
 kill -0 "$client"
 /usr/sbin/gfw-agent audit-reload "$pid"
 test "$owner" = "$(port)"
 test "$initial" = "$(mask)"
done
wait "$client" || { nft list table inet gfw;exit 1; }
wait "$peer"
nft list chain inet gfw packet_audit |grep 'counter packets 2400 '
GFW_PHASE=handoff /lab/audit.test -test.run '^TestLiveHandoff$' -test.v
kill -TERM "$pid"
wait "$pid"
trap - EXIT
nft delete table inet gfw

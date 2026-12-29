#!/bin/bash
# Isolated test of the actual VPP output node. Never connect to the host NICs.
set -euo pipefail
if [ "${1:-}" != --inside ];then
 docker run --rm --network none --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
  -v "${GFW_VPP_AUDIT_PLUGIN:?absolute plugin path}:/lab/gfw_audit_plugin.so:ro" \
  -v "$(cd "$(dirname "$0")" && pwd)/vpp-fence.sh:/lab/fence:ro" \
  --entrypoint /bin/bash "${GFW_AUDIT_IMAGE:?offline lab image}" /lab/fence --inside
 exit
fi
test "$$" = 1 && test -z "$(ip route)" && test ! -e /run/gfw-agent || exit 2
mkdir -p -m 700 /run/gfw-agent/vpp-audit
cp /lab/gfw_audit_plugin.so "$(dirname "$(find /usr/lib -name acl_plugin.so -print -quit)")/"
for side in a b;do
 ip netns add "$side"
 ip link add name "$side" type veth peer name eth0 netns "$side"
 ip link set dev "$side" up promisc on
 ip -n "$side" link set eth0 up
 ip netns exec "$side" ethtool -K eth0 tx off >/dev/null
done
ip -n a addr add 192.0.2.1/24 dev eth0
ip -n b addr add 192.0.2.2/24 dev eth0
cat >/tmp/fence.conf <<'CONF'
unix { nodaemon cli-listen /tmp/fence.sock runtime-dir /tmp/fence }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin gfw_audit_plugin.so { enable } }
buffers { buffers-per-numa 8192 page-size default }
CONF
vpp -c /tmp/fence.conf >/tmp/vpp.log 2>&1 &
for i in {1..100}; do test ! -S /tmp/fence.sock || break;sleep .05;done
ctl(){ vppctl -s /tmp/fence.sock "$@" |tr -d '\r'; }
for side in a b;do ctl create host-interface name "$side" v2 rx-size 2048 rx-per-block 8192;done
ctl set interface l2 xconnect host-a host-b
ctl set interface l2 xconnect host-b host-a
ctl gfw audit host-b host-a |grep 'GFW audit enabled'
ctl set interface state host-a up
ctl set interface state host-b up
ip netns exec b python3 -I - <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.2", 9000))
while True:
    data, addr = s.recvfrom(1024)
    s.sendto(data, addr)
PY
probe(){
 ip netns exec a python3 -I - "${1:-.75}" <<'PY'
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(float(sys.argv[1]))
msg = os.urandom(8)
s.sendto(msg, ("192.0.2.2", 9000))
try:
    assert s.recv(64) == msg
except TimeoutError:
    raise SystemExit(1)
PY
}
if probe;then echo "forwarded without agent"; exit 1;fi
ctl show errors |grep 'GFW audit unavailable'
python3 -I - <<'PY' &
import socket, time, mmap, os, struct, array
s = socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.bind('/run/gfw-agent/vpp-audit/vpp.sock')
s.listen()
s.settimeout(8)
# First NACK, then force a timeout. The final exchange must tolerate
# a 1.25s commit and accept the reply only after a separate ACK.
for action,expected in [("no",(0,)),("timeout",(0,)),("slow",(0,1))]:
    with s.accept()[0] as c:
        c.settimeout(4)
        hello=c.recv(9)
        assert len(hello)==8 and hello[:7]==b'GFWring'
        fd=os.memfd_create('test')
        os.ftruncate(fd,4*32768)
        ring=mmap.mmap(fd,4*32768)
        c.sendmsg([bytes([1])],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
        os.close(fd)
        expected_seq=0
        for side in expected:
            while True:
                desc=c.recv(9)
                seq,length=struct.unpack("!II",desc)
                expected_seq+=1
                assert seq==expected_seq and 0<length<=32768
                off=((seq-1)%4)*32768
                data=ring[off:off+length]
                assert data and len(data) % 128 == 0
                ipv4 = [data[i:i+4] for i in range(0,len(data),128) if data[i+2]==4]
                if ipv4: break
                c.send(desc)
            assert ipv4 == [bytes((3,side,4,17))]
            if action == "timeout":
                c.settimeout(6)
                assert c.recv(32769) == b"", "VPP did not fence the timed out socket"
                continue
            if action == "slow" and side == 0:
                time.sleep(1.25)
            c.send(desc if action=="slow" else bytes(8))
PY
worker=$!
sleep .15
if probe;then echo "forwarded after NACK";exit 1;fi
if probe 5;then echo "forwarded without ACK";exit 1;fi
probe 4
wait "$worker"
if probe;then echo "forwarded after socket loss";exit 1;fi
ctl show errors|grep 'GFW audit unavailable'
echo "PASS missing collector, NACK, timeout, delayed ACK, reply ACK, lost collector"

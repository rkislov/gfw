"""Isolated test traffic for vpp-inline.sh only. No external peers."""
import json
import os
import select
import socket
import struct

if os.getenv("GFW_AUDIT_LAB") != "isolated" or not __debug__:
    raise SystemExit("isolated qualification with assertions required")
assert os.getppid() > 0 and not os.path.exists("/run/gfw-agent")
assert {name for _, name in socket.if_nameindex()} == {"lo", "a", "b", "left", "right"}


def enter(name):
    fd = os.open("/run/netns/" + name, os.O_RDONLY)
    try:
        os.setns(fd, 0)
    finally:
        os.close(fd)

def udp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(addr)
    s.settimeout(2)
    return s

def capture():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind(("eth0", 3))
    s.settimeout(2)
    return s

def check_wire(cap, src, dst, payload, outgoing):
    frame, link = cap.recvfrom(65536)
    assert (link[2] == socket.PACKET_OUTGOING) == outgoing, link
    assert frame[12:14] == b"\x08\x00", frame[:14].hex()
    pkt = frame[14:]
    size = int.from_bytes(pkt[2:4], "big")
    assert pkt[0] == 0x45 and pkt[9] == 17 and size == len(payload)+28
    assert pkt[12:20] == socket.inet_aton(src[0])+socket.inet_aton(dst[0])
    assert struct.unpack_from("!HH", pkt, 20) == (src[1], dst[1])
    assert pkt[28:size] == payload
    return pkt[:size]

enter("a")
clients = [udp(("192.0.2.1", 46000+i)) for i in range(8)]
ca = capture()
ta = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
ta.bind(("eth0", 0))
enter("b")
server = udp(("192.0.2.2", 53))
blocked = udp(("192.0.2.2", 9002))
cb = capture()
tb = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
tb.bind(("eth0", 0))
with open("/tmp/gfw-ndpi.jsonl", "x") as out:
    def send(side, sock, target, payload, drop=False):
        tx, rx = (ca, cb) if side == "a" else (cb, ca)
        src, dst = sock.getsockname(), target.getsockname()
        assert sock.sendto(payload, dst) == len(payload)
        ip = check_wire(tx, src, dst, payload, True)
        print(json.dumps({"side": side, "ip": ip.hex()}), file=out)
        if not drop:
            assert target.recvfrom(65536) == (payload, src)
            assert ip == check_wire(rx, src, dst, payload, False)
    question = b"\x05audit\x07example\x00\x00\x01\x00\x01"
    answer = struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("192.0.2.42"))
    for i in range(256):
        c = clients[i % 8]
        send("a", c, server, struct.pack("!6H", i+1, 0x0100, 1, 0, 0, 0)+question)
        send("b", server, c, struct.pack("!6H", i+1, 0x8180, 1, 1, 0, 0)+question+answer)
    send("a", clients[0], blocked, b"audit-deny", True)
    ready = select.select([ca, cb, server, blocked, *clients], [], [], 1)[0]
    assert not ready, ("duplicate frame or leaked IPS marker", ready)
print("DNS sent=256 replies=256 sockets=8 duplicate=0 UDP/9002 delivered=0")

# Unassigned IPs keep the two kernels out of this synthetic stream.
# With distinct sequence numbers the inspector must reassemble both chunks.
def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for (v,) in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def segment(reply, seq, ack, flags, body=b"", drop=False):
    a, b = (2, 1) if reply else (1, 2)
    sp, dp = (80, client) if reply else (client, 80)
    src, dst = (socket.inet_aton(f"192.0.2.{10+x}") for x in (a, b))
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, flags, 32768, 0, 0) + body
    check = checksum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), seq, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + tcp
    mac = b"\x02\x00\x00\x00\x01"
    frame = mac + bytes([b]) + mac + bytes([a]) + b"\x08\x00" + ip
    sock, tx, rx = (tb, cb, ca) if reply else (ta, ca, cb)
    assert sock.send(frame) == len(frame)
    sent, addr = tx.recvfrom(65536)
    assert addr[2] == socket.PACKET_OUTGOING and sent == frame
    print(json.dumps({"side": "b" if reply else "a", "ip": ip.hex()}), file=out)
    if not drop:
        got, addr = rx.recvfrom(65536)
        assert addr[2] != socket.PACKET_OUTGOING and got == frame, (client, seq, ack)


with open("/tmp/gfw-ndpi.jsonl", "a") as out:
    for client in (47000, 47001):
        deny = client == 47001
        segment(False, 100, 0, 2)
        segment(True, 500, 101, 18)
        segment(False, 101, 501, 16)
        start = b"GET /audit-"
        end = (b"block" if deny else b"allow") + b" HTTP/1.1\r\nHost: audit.example\r\n\r\n"
        segment(False, 101, 501, 24, start)
        segment(True, 501, 101 + len(start), 16)
        segment(False, 101 + len(start), 501, 24, end, deny)
        if not deny:
            segment(True, 501, 101 + len(start + end), 24, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
    ready = select.select([ca, cb], [], [], 1)[0]
    assert not ready, ("duplicate frame or leaked HTTP request", ready)
print("HTTP split requests allowed=1 blocked=1")

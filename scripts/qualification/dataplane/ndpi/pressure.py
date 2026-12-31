"""Bounded DNS round trips only within the disconnected vpp-inline lab."""
import os
import select
import socket
import struct
import sys
import time
from pathlib import Path

if not __debug__ or os.getenv("GFW_AUDIT_LAB") != "isolated" or os.getenv("GFW_LAB_NDPI_RATES") != "1":
    raise SystemExit("use vpp-inline.sh in a disposable lab")
assert {name for _, name in socket.if_nameindex()} == {"lo", "a", "b", "left", "right"}


def udp(ns, addr, port):
    fd = os.open("/run/netns/" + ns, os.O_RDONLY)
    try:
        os.setns(fd, 0)
    finally:
        os.close(fd)
    assert {name for _, name in socket.if_nameindex()} == {"lo", "eth0"}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
    s.bind((addr, port))
    return s


def usage(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


server = udp("b", "192.0.2.2", 53)
server.settimeout(4)
clients = [udp("a", "192.0.2.1", 48000+i) for i in range(8)]
for c in clients:
    c.connect(server.getsockname())
# No privileges required during the exchange.
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
query = struct.pack("!6H", 0, 0x0100, 1, 0, 0, 1) + b"\x05audit\x07example\x00\x00\x01\x00\x01"
pad = 1400 - len(query) - 15
query += b"\x00" + struct.pack("!7H", 41, 1400, 0, 0, pad+4, 12, pad) + bytes(pad)
assert len(query) == 1400
bits = 1428 * 8
total = 0
for rate, duration in [(100, 10), (250, 5)]:
    amount = int(rate * 1000000 * duration / bits)
    sent = got = peak = 0
    received = bytearray(amount)
    pid = os.fork()
    if pid == 0:
        for i in range(amount):
            p, src = server.recvfrom(2048)
            serial = int.from_bytes(p[-4:], "big")
            assert src == ("192.0.2.1", 48000 + serial % 8)
            assert len(p) == 1400 and not received[serial] and p[2:-4] == query[2:-4]
            received[serial] = 1
            assert server.sendto(p[:2]+b"\x81\x80"+p[4:], src) == len(p)
        os._exit(0)
    baseline = [usage(p) for p in sys.argv[1:]]
    start = time.monotonic()
    # A saturated path can take longer to send the same number of
    # packets. Count the full duration, including drain, in goodput.
    while got < amount and (elapsed := time.monotonic()-start) < 25:
        goal = min(amount, int(elapsed*rate*1000000/bits)+1, sent+16, got+128)
        while sent < goal:
            p = struct.pack("!H", sent & 65535) + query[2:-4] + struct.pack("!I", sent)
            assert clients[sent%8].send(p) == len(p)
            sent += 1
        peak = max(peak, sent-got)
        timeout = min(0.001, max(0, sent*bits/(rate*1000000)-elapsed)) if sent < amount and sent-got < 128 else 0.01
        for c in select.select(clients, [], [], timeout)[0]:
            p = c.recv(2048)
            serial = int.from_bytes(p[-4:], "big")
            assert serial < sent and not received[serial] and clients[serial%8] == c
            assert p[:4] == struct.pack("!HH",serial & 65535,0x8180) and p[4:-4] == query[4:-4]
            received[serial] = 1
            got += 1
    elapsed = time.monotonic()-start
    cores = [(usage(p)-base)/elapsed for p,base in zip(sys.argv[1:],baseline)]
    print(f"lab target={rate} sent={sent} replies={got} peak={peak} duration={elapsed:.4f} "
          f"Mbps/dir={got*bits/elapsed/1e6:.2f} VPP_cores={cores[0]:.3f} IPS_cores={cores[1]:.3f}", flush=True)
    assert os.waitpid(pid,0) == (pid,0) and sent == got == amount and all(received)
    assert not select.select([*clients, server], [], [], 0.2)[0]
    total += amount
print("pressure pairs",total)

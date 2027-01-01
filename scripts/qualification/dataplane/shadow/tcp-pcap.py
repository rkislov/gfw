#!/usr/bin/env python3
"""Synthetic TCP streams for packet-by-packet comparison in inline IPS mode."""
import argparse
from pathlib import Path
import struct


LAN, WAN = bytes((192, 0, 2, 2)), bytes((198, 51, 100, 2))
LAN_MAC, WAN_MAC = bytes.fromhex("020000000102"), bytes.fromhex("020000000202")
RULES = b'''alert tcp any any -> any 9101 (msg:"GFW client note"; flow:only_stream; content:"client-note"; sid:1002201; rev:1;)
alert tcp any 9101 -> any any (msg:"GFW server note"; flow:only_stream; content:"server-note"; sid:1002202; rev:1;)
drop tcp any any -> any 9102 (msg:"GFW client stop"; flow:only_stream; content:"client-stop"; sid:1002203; rev:1;)
drop tcp any 9102 -> any any (msg:"GFW server stop"; flow:only_stream; content:"server-stop"; sid:1002204; rev:1;)
'''
SIDS = (1002201, 1002202, 1002203, 1002204)
DROP_SIDS = frozenset(SIDS[2:])


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def frame(pid, side, sport, dport, seq, ack, flags, body, lan=LAN, wan=WAN):
    src, dst = (wan, lan) if side else (lan, wan)
    macs = LAN_MAC + WAN_MAC if side else WAN_MAC + LAN_MAC
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 32768, 0, 0) + body
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), pid, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (macs + b"\x08\x00" + ip + tcp).ljust(60, b"\x00")


def cases():
    """Return (egress side 0 WAN / 1 LAN, Ethernet frame, expected SIDs).

    The expected SID belongs to the segment completing a match in inline
    mode. Clean streams end at an ACK. No packet follows a blocked segment
    on its connection. Each call creates the same independent corpus.
    """
    packets = []

    def connect(client, server):
        ports = (client, server)
        seq = [100000 + client, 900000 + client]

        def send(side, body=b"", hits=(), *, syn=False, repeat=False):
            other = 1 - side
            flags = (0x12 if side else 0x02) if syn else (0x18 if body else 0x10)
            start = seq[side] - len(body) if repeat else seq[side]
            ack = 0 if flags == 0x02 else seq[other]
            wire = frame(len(packets)+1, side, ports[side], ports[other], start, ack, flags, body)
            packets.append((side, wire, hits))
            if not repeat:
                seq[side] += len(body) + int(syn)

        send(0, syn=True)
        send(1, syn=True)
        send(0)
        return send

    send = connect(24001, 9101)
    send(0, b"first client-")
    send(0, b"first client-", repeat=True)  # same TCP bytes, new IPv4 ID
    send(1)
    send(0, b"note!", (1002201,))
    send(1, b"server-note", (1002202,))
    send(0)

    send = connect(24002, 9101)
    send(0, b"client-note", (1002201,))
    send(1, b"second serv")
    send(0)
    send(1, b"er-note.", (1002202,))
    send(0)

    send = connect(24003, 9102)
    send(0, b"client-stop", (1002203,))

    send = connect(24004, 9102)
    send(0, b"please client-s")
    send(1)
    send(0, b"top!", (1002203,))

    send = connect(24005, 9102)
    send(0, b"request")
    send(1, b"server-stop", (1002204,))

    send = connect(24006, 9102)
    send(0, b"request")
    send(1, b"server-")
    send(0)
    send(1, b"stop", (1002204,))

    # Wrong direction, wrong case and right literal on the wrong port.
    send = connect(24007, 9101)
    send(0, b"server-note client-Note client-stop")
    send(1, b"client-note server-Note server-stop")
    send(0)

    send = connect(24008, 9102)
    send(0, b"server-stop client-stoP client-note")
    send(1, b"client-stop server-stoP server-note")
    send(0)
    return packets


def capture(path):
    packets = cases()
    with Path(path).open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for pid, (_, wire, _) in enumerate(packets, 1):
            out.write(struct.pack("<IIII", 1700000000, pid*1000, len(wire), len(wire)))
            out.write(wire)
    return packets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--rules", type=Path)
    args = parser.parse_args()
    packets = capture(args.pcap)
    if args.rules:
        args.rules.write_bytes(RULES)
    print(f"TCP packets={len(packets)} expected_hits={sum(bool(h) for _, _, h in packets)}")

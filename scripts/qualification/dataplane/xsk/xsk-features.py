#!/usr/bin/env python3
"""Read netdev XDP features without loading a BPF program or binding an XSK."""
import socket
import struct
import sys

def attrs(data):
    pos = 0
    while pos < len(data):
        size, kind = struct.unpack_from("=HH", data, pos)
        if size < 4 or size > len(data)-pos:
            raise ValueError("invalid netlink attribute")
        yield kind & 0x3fff, data[pos+4:pos+size]
        pos += (size+3) & ~3

def get(sock, family, cmd, seq, kind, value):
    attr = struct.pack("=HH", len(value)+4, kind) + value + bytes(-len(value)%4)
    request = struct.pack("=IHHIIBBH", 20+len(attr), family, 1, seq, 0, cmd, 1, 0) + attr
    sock.sendto(request, (0, 0))
    reply, peer = sock.recvfrom(65536)
    length, typ, _, number, _ = struct.unpack_from("=IHHII", reply)
    if typ == 2:
        raise OSError(-struct.unpack_from("=i", reply, 16)[0], "generic netlink request")
    if peer[0] or typ != family or seq != number or not 20 <= length <= len(reply):
        raise ValueError("unexpected kernel response")
    return dict(attrs(reply[20:length]))

def main(ports):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
        sock.settimeout(3)
        info = get(sock, 0x10, 3, 1, 2, b"netdev\0")
        family, = struct.unpack("=H", info[1])
        for seq, port in enumerate(ports, 2):
            idx = struct.pack("=I", socket.if_nametoindex(port))
            reply = get(sock, family, 1, seq, 1, idx)
            if reply[1] != idx:
                raise ValueError("interface mismatch")
            features, = struct.unpack("=Q", reply[3])
            print(f"{port} xdp_features={features:#x} xsk_zerocopy={int(bool(features & 8))}")
if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("specify test ports")
    main(sys.argv[1:])

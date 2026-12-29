"""Compare overlapping ACL decisions via veth only."""
import select
import socket
import struct
import sys

endpoints = [(socket.AF_INET, "192.0.2.2"), (socket.AF_INET6, "2001:db8::2")]
tests = [(kind, port) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)
         for port in (8000, 8001, 8002)]
if sys.argv[1] == "unsolicited":
    # Send from the WAN without an initiating packet from LAN.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("192.0.2.1", 8200))
        s.settimeout(.45)
        import subprocess
        subprocess.run(["ip", "netns", "exec", "b", "python3", "-c",
                        "import socket; socket.socket(2,2).sendto(b'test',('192.0.2.1',8200))"], check=True)
        assert not select.select([s], [], [], .45)[0]
elif sys.argv[1] == "server":
    sockets = []
    for family, address in endpoints:
        for kind, port in tests:
            s = socket.socket(family, kind)
            s.bind((address, port))
            if kind == socket.SOCK_STREAM:
                s.listen()
            sockets.append(s)
    while True:
        for s in select.select(sockets, [], [])[0]:
            if s.type == socket.SOCK_STREAM:
                s.accept()[0].close()
            else:
                data, peer = s.recvfrom(1024)
                s.sendto(data, peer)
else:
    for family, address in endpoints:
        v4 = family == socket.AF_INET
        proto = socket.IPPROTO_ICMP if v4 else socket.IPPROTO_ICMPV6
        with socket.socket(family, socket.SOCK_RAW, proto) as ping:
            ping.settimeout(2)
            packet = struct.pack("!BBHHH", 8 if v4 else 128, 0, 0, 1, 1)
            if v4:
                packet = packet[:2] + struct.pack("!H", 65535 - sum(struct.unpack("!4H", packet))) + packet[4:]
            ping.sendto(packet, (address, 0))
            data, peer = ping.recvfrom(1024)
            assert peer[0] == address and data[20 if v4 else 0] == (0 if v4 else 129)
        for kind, port in tests:
            with socket.socket(family, kind) as s:
                s.settimeout(.4)
                try:
                    s.connect((address, port))
                    if kind == socket.SOCK_DGRAM:
                        s.send(b"probe")
                        assert s.recv(64) == b"probe"
                    passed = True
                except (TimeoutError, PermissionError):
                    passed = False
                expected = port == 8000 or (port == 8001 and kind == socket.SOCK_STREAM)
                assert passed == expected, (address, kind, port, passed)
    print("14/14 IPv4 IPv6 TCP UDP ICMP")

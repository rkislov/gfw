"""Check the staged TCP corpus independently of either IPS implementation."""
from collections import Counter
from pathlib import Path
import re
import runpy
import struct
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
tcp = runpy.run_path(str(HERE / "tcp-pcap.py"))
udp = runpy.run_path(str(HERE / "shadow-pcap.py"))


class TestTCP(unittest.TestCase):
    def test_wire_and_streams(self):
        rules = {}
        for rule in tcp["RULES"].splitlines():
            match = re.fullmatch(rb'(alert|drop) tcp any (any|\d+) -> any (any|\d+) '
                                 rb'\(msg:"[^"]+"; flow:only_stream; content:"([ -~]+)"; '
                                 rb'sid:(\d+); rev:1;\)', rule)
            self.assertIsNotNone(match)
            action, source, dest, content, sid = match.groups()
            self.assertNotIn(int(sid), rules)
            rules[int(sid)] = (source, dest, content)
            self.assertEqual(action == b"drop", int(sid) in tcp["DROP_SIDS"])
        self.assertEqual(tuple(rules), tcp["SIDS"])
        packets = tcp["cases"]()
        self.assertLessEqual(len(packets), 80)
        sessions, blocked, repeats, matches = {}, set(), [], Counter()
        for pid, (side, wire, expected) in enumerate(packets, 1):
            self.assertIn(side, (0, 1))
            self.assertIsInstance(expected, tuple)
            src, dst = ("WAN", "LAN") if side else ("LAN", "WAN")
            self.assertEqual(wire[:14], udp[dst+"_MAC"] + udp[src+"_MAC"] + b"\x08\x00")
            size = int.from_bytes(wire[16:18], "big")
            ip = wire[14:14+size]
            self.assertEqual(len(wire), max(60, 14+size))
            self.assertFalse(any(wire[14+size:]))
            self.assertEqual(ip[:2], b"\x45\0")
            self.assertEqual(ip[4:10], struct.pack("!HHBB", pid, 0x4000, 64, 6))
            self.assertEqual(ip[12:20], udp[src] + udp[dst])
            self.assertEqual(udp["checksum"](ip[:20]), 0)
            pseudo = ip[12:20] + struct.pack("!HH", 6, len(ip)-20)
            self.assertEqual(udp["checksum"](pseudo + ip[20:]), 0)
            sp, dp, seq, ack, off, flags = struct.unpack_from("!HHIIBB", ip, 20)
            self.assertEqual(off, 0x50)
            data = ip[40:]
            client, server = (dp, sp) if side else (sp, dp)
            self.assertNotIn(client, blocked)
            if flags == 2:
                self.assertNotIn(client, sessions)
                self.assertEqual((side, ack, data), (0, 0, b""))
                sessions[client] = (server, [seq, None], [b"", b""], [])
            port, cursor, streams, history = sessions[client]
            self.assertEqual(server, port)
            if len(history) < 3:
                self.assertEqual((side, flags, data), [(0, 2, b""), (1, 18, b""), (0, 16, b"")][len(history)])
                if side == 1:
                    cursor[1] = seq
            else:
                self.assertEqual(flags, 0x18 if data else 0x10)
            if flags & 16:
                self.assertEqual(ack, cursor[1-side])

            before = streams[side]
            if seq != cursor[side]:
                self.assertTrue(data)
                self.assertEqual(history[-1], ip[20:])
                self.assertFalse(expected)
                repeats.append(pid)
            else:
                cursor[side] += len(data) + bool(flags & 2)
                streams[side] += data
            history.append(ip[20:])
            hits = []
            for sid, (source, dest, content) in rules.items():
                if (source in (b"any", str(sp).encode()) and dest in (b"any", str(dp).encode())
                        and content not in before and content in streams[side]):
                    hits.append(sid)
                    matches[sid, content in data] += 1
            self.assertEqual(expected, tuple(hits), f"IPv4 ID {pid}")
            if tcp["DROP_SIDS"].intersection(hits):
                blocked.add(client)

        self.assertEqual(len(sessions), 8)
        self.assertEqual(len(blocked), 4)
        self.assertEqual(repeats, [5])
        self.assertEqual(matches, Counter((sid, whole) for sid in rules for whole in (True, False)))

    def test_pcap(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "offline.pcap"
            self.assertEqual(tcp["capture"](path), tcp["cases"]())
            with path.open("rb") as f:
                self.assertEqual(struct.unpack("<IHHIIII", f.read(24)), (0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for i, (_, wire, _) in enumerate(tcp["cases"](), 1):
                    _, us, caplen, size = struct.unpack("<IIII", f.read(16))
                    self.assertEqual((us, caplen, size), (i*1000, len(wire), len(wire)))
                    self.assertEqual(f.read(caplen), wire)
                self.assertEqual(f.read(), b"")


if __name__ == "__main__":
    unittest.main()

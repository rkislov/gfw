import base64
import copy
import json
from ipaddress import IPv4Address
from pathlib import Path
import runpy
import struct
import unittest


reconcile = runpy.run_path(str(Path(__file__).with_name("receipts.py")))["reconcile"]
A, B, NOTICE = 1002001, 1002002, 1002003
LAN, WAN = "192.0.2.2", "198.51.100.2"


def frame(p, body):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, p["size"], p["id"], 0x4000, 64, 17, 0,
                     IPv4Address(p["src"]).packed, IPv4Address(p["dst"]).packed)
    total = sum(struct.unpack("!10H", ip))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    ip = ip[:10] + struct.pack("!H", total ^ 65535) + ip[12:]
    udp = struct.pack("!4H", p["sport"], p["dport"], len(body) + 8, 0)
    return (bytes.fromhex("0200000002020200000001020800") + ip + udp + body).ljust(60, b"\0")


def fixture():
    packets, rows, observed, alerts = [], [], [], []

    def add(pid, direction, sport, dport, body, hits, drops=None, deny=False):
        src, dst = (LAN, WAN) if direction == "wan" else (WAN, LAN)
        p = dict(id=pid, direction=direction, src=src, dst=dst, sport=sport, dport=dport,
                 size=28 + len(body), rule="deny" if deny else "allow",
                 action="drop" if deny else "egress")
        rows.append(dict(p, event_id=f"vpp-{pid}"))
        p["hits"] = hits
        packets.append(p)
        if deny:
            return
        if drops is not None:
            p["drop_sids"] = drops
        else:
            drops = hits
        observed.append(dict(id=pid, direction=direction, hits=hits.copy(), would_drop=bool(drops)))
        for sid in reversed(hits):
            alerts.append(dict(event_type="alert", src_ip=src, dest_ip=dst, src_port=sport,
                               dest_port=dport, proto="UDP", packet_info={"linktype": 1},
                               packet=base64.b64encode(frame(p, body)).decode(),
                               alert=dict(signature_id=sid,
                                          action="blocked" if sid in drops else "allowed")))

    add(1, "wan", 8052, 9002, b"audit-deny", [A])
    add(2, "lan", 9003, 8054, b"return-deny", [B])
    add(3, "wan", 9003, 9002, b"return-deny audit-deny", [A, B])
    add(4, "lan", 9003, 9999, b"return-deny", [], deny=True)
    add(5, "wan", 8052, 9002, b"audit-pass", [])
    add(6, "lan", 9003, 8054, b"notice", [NOTICE], [])
    add(7, "wan", 8052, 9002, b"audit-deny notice", [A, NOTICE], [A])
    alerts.append({"event_type": "stats"})
    return [packets, rows, observed, alerts, [6, 5], "ab" * 32]


class TestReceipts(unittest.TestCase):
    def setUp(self):
        self.args = fixture()

    def reject(self, key, value):
        args = copy.deepcopy(self.args)
        obj = args
        for k in key[:-1]:
            obj = obj[k]
        obj[key[-1]] = value
        with self.subTest(key=key, value=value), self.assertRaises(ValueError):
            reconcile(*args)

    def test_decisions(self):
        for part in self.args[1:4]:
            part.reverse()
        before = copy.deepcopy(self.args)
        rows = reconcile(*self.args)
        self.assertEqual(self.args, before)
        self.assertEqual(json.loads(json.dumps(rows)), rows)
        self.assertEqual([r["packet_id"] for r in rows], list(range(1, 8)))
        self.assertEqual([r["reason"] for r in rows],
                         ["ips_block"] * 3 + ["acl_drop", "pass", "ips_alert", "ips_block"])
        self.assertEqual(rows[2]["ips_hits"], [A, B])
        self.assertEqual(rows[3]["ips_action"], "not_inspected")
        self.assertEqual(rows[5], dict(event_id="vpp-6", packet_id=6, direction="lan",
                                       policy="ab" * 32, acl_rule="allow", acl_action="egress",
                                       shadow_hits=[NOTICE], ips_hits=[NOTICE], ips_action="allowed",
                                       forwarded=True, reason="ips_alert"))
        self.assertEqual([r["packet_id"] for r in rows if r["forwarded"]], [5, 6])

    def test_missing_second_drop(self):
        self.args[3].pop(2)
        with self.assertRaises(ValueError):
            reconcile(*self.args)
        self.args[3].pop(2)
        with self.assertRaises(ValueError):
            reconcile(*self.args)

    def test_tcp_stream_alerts(self):
        tcp = runpy.run_path(str(Path(__file__).with_name("tcp-pcap.py")))
        original, packets, rows, observed, alerts, egress = [], [], [], [], [], []
        for pid, (side, wire, hits) in enumerate(tcp["cases"](), 1):
            size = int.from_bytes(wire[16:18], "big")
            ip = wire[14:14+size]
            original.append(ip)
            src, dst = (WAN, LAN) if side else (LAN, WAN)
            sport, dport = struct.unpack_from("!HH", ip, 20)
            p = dict(id=pid, src=src, dst=dst, sport=sport, dport=dport, size=size,
                     direction="lan" if side else "wan", rule="allow", action="egress")
            drops = [sid for sid in hits if sid in tcp["DROP_SIDS"]]
            packets.append(dict(p, hits=list(hits), drop_sids=drops))
            rows.append(dict(p, event_id=f"vpp-tcp-{pid}"))
            observed.append(dict(id=pid, direction=p["direction"], hits=list(hits), would_drop=bool(drops)))
            if not drops:
                egress.append(pid)
            for sid in hits:
                alerts.append(dict(event_type="alert", src_ip=src, dest_ip=dst, src_port=sport,
                                   dest_port=dport, proto="TCP", packet=base64.b64encode(wire).decode(),
                                   alert=dict(signature_id=sid, action="blocked" if drops else "allowed")))
        args = (packets, rows[::-1], observed, alerts, egress, "ab"*32)
        records = reconcile(*args, original_ips=original[::-1])
        self.assertEqual([r["packet_id"] for r in records if r["reason"] == "ips_alert"], [7, 8, 13, 16])
        self.assertEqual([r["packet_id"] for r in records if not r["forwarded"]], [21, 27, 32, 39])
        for invalid in (None, original[:-1], original + [original[0]]):
            with self.assertRaises(ValueError):
                reconcile(*args, original_ips=invalid)
        first = alerts[0]
        for proto in ("UDP", "tcp", None):
            alerts[0] = dict(first, proto=proto)
            with self.assertRaisesRegex(ValueError, "EVE proto"):
                reconcile(*args, original_ips=original)
        # A matching tuple, length and SID do not authenticate the TCP data.
        raw = base64.b64decode(first["packet"])
        for offset in (38, 42, 46, 47, 54):
            altered = bytearray(raw)
            altered[offset] ^= 0x80 if offset == 46 else 1
            alerts[0] = dict(first, packet=base64.b64encode(altered).decode())
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "TCP header|IPv4 bytes"):
                reconcile(*args, original_ips=original)

    def test_duplicate_missing_or_extra(self):
        for i in range(5):
            self.reject([i], self.args[i] + [self.args[i][0]])
            self.reject([i], self.args[i][1:])
        self.reject([1, 1, "event_id"], "vpp-1")
        self.reject([1, 0, "event_id"], "")
        self.reject([1, 0, "id"], 44)
        self.reject([2, 0, "id"], 4)
        self.reject([0, 3, "hits"], [A])
        self.reject([4], [6, 5, 9])
        self.reject([4], [6, 5, 4])
        self.reject([4], [6, 5, 2])
        self.reject([4], [5])
        self.reject([3], self.args[3][:5] + self.args[3][6:])  # missing notice on mixed hit
        self.reject([5], "ab" * 31)
        self.reject([5], "z" * 64)
        with self.assertRaises(ValueError):
            reconcile([], [], [], [], [], self.args[5])

    def test_values(self):
        for k, v in dict(direction="lan", src=WAN, dst=LAN, sport=8053, dport=9004,
                         size=48, action="drop", rule="other").items():
            self.reject([1, 0, k], v)
        self.reject([1, 0, "id"], True)
        self.reject([2, 0, "direction"], "lan")
        self.reject([2, 0, "would_drop"], 1)
        self.reject([2, 0, "would_drop"], False)
        self.reject([2, 2, "hits"], [B, A])
        self.reject([2, 2, "hits"], [B, B])
        self.reject([0, 5, "drop_sids"], [B])
        self.reject([3, 0, "alert", "signature_id"], 1002004)
        self.reject([3, 0, "alert", "action"], "allowed")
        self.reject([3, 4, "alert", "action"], "blocked")
        self.reject([3, 4, "alert", "action"], "drop")
        self.reject([3, 0, "dest_port"], 9004)
        self.reject([3, 0, "event_type"], "flow")
        self.reject([3, 0, "packet_info", "linktype"], 101)

    def test_ethernet_ipv4_udp(self):
        raw = base64.b64decode(self.args[3][0]["packet"])
        for bad in (None, "%%%", base64.b64encode(raw[:30]).decode(),
                    base64.b64encode(raw[14:]).decode(), base64.b64encode(raw * 2).decode()):
            self.reject([3, 0, "packet"], bad)
        self.reject([3, 0, "packet"], base64.b64encode(raw[:14] + b"\x41" + raw[15:]).decode())
        # EtherType, IP version, IHL, total length, ID, fragment markers,
        # protocol, addresses, ports and UDP length.
        for i in (12, 14, 16, 19, 20, 21, 23, 26, 30, 34, 36, 38):
            bad = bytearray(raw)
            bad[i] ^= 0x20 if i in (14, 20) else 1
            self.reject([3, 0, "packet"], base64.b64encode(bad).decode())
        duplicate = bytearray(base64.b64decode(self.args[3][2]["packet"]))
        duplicate[42] ^= 1
        self.reject([3, 2, "packet"], base64.b64encode(duplicate).decode())


if __name__ == "__main__":
    unittest.main()

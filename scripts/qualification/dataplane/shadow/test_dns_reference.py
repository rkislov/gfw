import io
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
dns = runpy.run_path(str(HERE/"dns-reference.py"))


def event(frame, sid):
    return {"pcap_cnt": frame, "event_type": "alert",
            "alert": {"signature_id": sid, "action": "allowed"}}


class DNSProof(unittest.TestCase):
    def setUp(self):
        # Both predicates match the apex. Only one matches a subdomain.
        self.image = (b"GFD1"+struct.pack("!II4sB3x", 2, 1, dns["HOME"], 24)
                      + struct.pack("!IBBH", 71, 8, 11, 0)+b".example"
                      + struct.pack("!IBBH", 3, 7, 1, 7)+b"example")
        self.rows, _ = dns["inventory"](self.image)
        stream = io.BytesIO()
        self.cases = dns["fixtures"](self.rows, stream)
        self.pcap = stream.getvalue()
        self.eve = [event(i, sid) for i in [1, 3, 6, 8] for sid in (3, 71)]
        self.eve.extend([event(4, 71), event(9, 71)])
        self.eve.append({"event_type": "stats", "stats": {"decoder": {"pkts": 10}}})
        self.native = b"1 71 3\n2\n3 71 3\n4 71\n5\n6 71 3\n7\n8 71 3\n9 71\n10\n"

    def test_exclusions_and_frozen_corpus(self):
        image = (b"GFD1"+struct.pack("!II4sB3x", 3, 0, dns["HOME"], 24)+self.image[20:]
                 + struct.pack("!IBBH", 99, 8, 57, 0)+b".example")
        data = image + b"\x01\x0c\x01\x0csafe.example"
        rows, _ = dns["inventory"](data)
        self.assertEqual(rows[99], (b".example", 57, 0, ((b"safe.example", 1, 12),)))
        for suffix in (b"", b"\x00", b"\x05", b"\x01\x0c\x02\x00safe.example",
                       b"\x01\x0c\x08\x0csafe.example", b"\x01\x0c\x01\x0bsafe.example",
                       b"\x01\x0c\x01\x00safe.examp"):
            with self.assertRaises(ValueError):
                dns["inventory"](image + suffix)
        original, frozen = io.BytesIO(), io.BytesIO()
        dns["fixtures"](self.rows, original)
        self.assertEqual(dns["prior_fixtures"](self.rows, rows, frozen), self.cases)
        self.assertEqual(original.getvalue(), frozen.getvalue())
        extended = dns["fixtures"](rows, io.BytesIO())
        self.assertIn((-99, False, False), extended)
        self.assertGreater(len(extended), len(self.cases)+6)
        for changed in ({}, {**rows, 3: rows[99]}):
            with self.assertRaises(ValueError):
                dns["prior_fixtures"](self.rows, changed, io.BytesIO())

    def test_full_snapshot_never_loses_unindexed_alerts(self):
        actual = self.eve + [event(3, 92), event(7, 92), event(7, 90)]
        outside = {}
        selected = dns["indexed_events"](actual, self.rows, len(self.cases), outside)
        self.assertEqual(list(selected), self.eve)
        self.assertEqual(outside, {92: dict(count=2, first=3), 90: dict(count=1, first=7)})
        for bad in (event(11, 92), event(0, 92), event(3, 0), event(1, 0x100000000),
                    dict(event(1, 92), alert=dict(signature_id=92, action="blocked"))):
            with self.assertRaises(ValueError):
                list(dns["indexed_events"]([bad], self.rows, len(self.cases), {}))

    def test_compare(self):
        self.assertEqual(dns["compare"](self.rows, self.cases, self.native, self.eve),
                         dict(packets=10, alerts=10, multiple=4, clean=4))
        for bad in [b"71", b"3 71", b"3 3", b"3 90"]:
            with self.assertRaises(ValueError):
                dns["compare"](self.rows, self.cases, self.native.replace(b"71 3", bad), self.eve)
        for events in [[], self.eve[:-1], self.eve+[event(2, 3)], self.eve+self.eve]:
            with self.assertRaises(ValueError):
                dns["compare"](self.rows, self.cases, self.native, events)
        with self.assertRaises(ValueError):
            dns["compare"](self.rows, self.cases, self.native[:-3], self.eve)

    def test_snapshot(self):
        lines = [b"# disabled", b"alert dns ... (sid:71;)", b"alert tcp ... (sid:1;)",
                 b"alert dns ... (sid:3;)"]
        self.assertEqual(dns["select"](lines, self.rows, 1), lines[1]+b"\n"+lines[3]+b"\n")
        for bad in [lines[:-1], lines[::-1], lines+[lines[-1]], lines[1::2]]:
            with self.assertRaises(ValueError):
                dns["select"](bad, self.rows, 1)
        for bad in [self.image[:-1], self.image+b"!", self.image.replace(b"GFD1", b"GFD0")]:
            with self.assertRaises(ValueError):
                dns["inventory"](bad)
        with self.assertRaises(ValueError):
            dns["positive"](1, b"..invalid", 11, 0)

    @unittest.skipUnless(shutil.which("cc"), "requires C11")
    def test_replay(self):
        with tempfile.TemporaryDirectory() as work:
            exe, image = Path(work)/"replay", Path(work)/"index"
            image.write_bytes(self.image)
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
                            "-I", HERE.parents[3]/"deploy/vpp", HERE/"dns-replay.c", "-o", exe],
                           check=True)
            result = subprocess.run([exe, image], input=self.pcap, stdout=subprocess.PIPE, check=True)
            self.assertEqual(result.stdout, self.native)
            for bad in [b"", self.pcap[:-1], self.pcap+b"?", self.pcap[:52]+b"\x86\xdd"+self.pcap[54:]]:
                self.assertNotEqual(subprocess.run([exe, image], input=bad,
                                                   stdout=subprocess.DEVNULL).returncode, 0)


if __name__ == "__main__":
    unittest.main()

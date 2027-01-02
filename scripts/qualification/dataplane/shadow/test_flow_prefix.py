"""A verified accepted prefix is still a failed speed test."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch


class PrefixTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name("flow-audit.py")
        with patch.object(Path, "read_text", return_value='{"packets": 2, "alerts": 0}'):
            lab = runpy.run_path(str(path))
        self.verify = lab["verify"]
        lab["ref"]["inventory"] = lambda *a: ({}, 0)
        frame = lab["tcp"]["frame"](1, 0, 1234, 80, 1, 0, 2, b"")
        ip = frame[14:]
        digest = hashlib.sha256(b"\x04\x06"+ip[2:6]+b"\0"+ip[33:34]+ip[24:32]).hexdigest()
        fields = [""]*14
        fields[6], fields[13] = digest[:32], "010100000000"
        self.row = "\t".join((lab["RUN"]+"1", "wan", "egress", "wanweb", "192.0.2.2",
                             "198.51.100.2", "1234", "80", "40", "1", "6", "238", "|".join(fields)))+"\n"
        self.header = "GFW rejected prefix=1 lan=0 drops=0 bits=672 passes=1\n"
        self.pcap = lab["ref"]["dns"]["PCAP"] + (struct.pack("<4I", 1, 0, 60, 60)+frame)*2
        lab["REPORT"]["pcap"] = hashlib.sha256(self.pcap).hexdigest()

    def check_export(self, stream):
        def binary(path, mode):
            return io.BytesIO(self.pcap if path == "test.pcap" else b"1\n2\n")

        self.output = io.StringIO()
        with patch.object(Path, "read_bytes", return_value=b""), patch("builtins.open", binary), \
                patch("sys.stdin", io.StringIO(stream)), redirect_stdout(self.output):
            self.verify(1)

    def test_huge_ring_needs_consistent_kernel_and_producer_counters(self):
        ring = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["ring_capacity"]
        old = "GFW WAL async acked 4 pending 0 capacity 524288 high-water 4"
        huge = "GFW WAL HugeTLB=1083392 KiB\n"
        self.assertEqual(ring(old), 524288)
        full = old.replace("524288", "4194304")
        self.assertEqual(ring(huge+full), 4194304)
        for log in (huge+old, huge+huge+full, huge.replace("1083392", "0")+full, full):
            with self.assertRaises(ValueError):
                ring(log)

    def test_partial_capture_checks_first_row_and_rejects_rate(self):
        with self.assertRaises(SystemExit) as result:
            self.check_export(self.header+self.row)
        self.assertEqual(result.exception.code, 42)
        record = json.loads(self.output.getvalue())
        self.assertEqual((record["status"], record["wan"], record["lan"]), ("rejected", 1, 0))
        report = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))
        with self.assertRaisesRegex(ValueError, "saturated"):
            report["result"]("", record, {}, 2, True)

    def test_prefix_rejects_incomplete_response_inspection(self):
        report = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))
        head = "GFW WAL volume detached\nGFW file db_full=1\nGFW file pollers=2 cpu=2\n"
        for state in ("", "GFW Flowbits alerts=1 deferred=1 incomplete=0",
                      "GFW Flowbits alerts=0 deferred=0 incomplete=0\nGFW Flowbits alerts=0 deferred=0 incomplete=1"):
            with self.assertRaisesRegex(ValueError, "response inspection"):
                report["rejected_prefix"](head+state, {}, {}, 1)

    def test_malformed_or_incomplete_cannot_return_a_prefix(self):
        data = self.header+self.row
        for bad in (self.header, data[:-1], data+self.row, data.replace("672", "671"),
                    data.replace("lan=0", "lan=1"), data.replace("passes=1", "passes=2"),
                    data.replace("wanweb", "wan1"), data.replace("prefix=1", "prefix=2"),
                    self.row, data.replace("010100000000", "010100000001")):
            with self.subTest(header=bad.splitlines()[0][:25]):
                with self.assertRaises((AssertionError, SystemExit)) as caught:
                    self.check_export(bad)
                self.assertNotEqual(getattr(caught.exception, "code", None), 42)
                self.assertFalse(self.output.getvalue())
        self.pcap = self.pcap[:-1]+b"z"
        with self.assertRaises(AssertionError):
            self.check_export(data)

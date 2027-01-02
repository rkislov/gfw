"""Check both sides of the isolated PG recipes without VPP or root."""
from collections import Counter
import os
from pathlib import Path
import re
import runpy
import struct
import tempfile
import unittest

here = Path(__file__).resolve().parent
mix = runpy.run_path(str(here / "mix-packets.py"))


class MixTest(unittest.TestCase):
    def test_wire_rates(self):
        checker = (here / "mix-check.sh").read_text()
        for name, recipe in mix["recipes"].items():
            with self.subTest(profile=name):
                match = re.search(rf"{name}\) pps=(\d+); cycle=(\d+);;", checker)
                rate, cycle = map(int, match.groups())
                self.assertEqual(rate, round(125_000_000*len(recipe)/(sum(recipe)+20*len(recipe))))
                self.assertEqual(cycle % len(recipe), 0)
                self.assertEqual(cycle % 64, 0)
        self.assertEqual(Counter(mix["recipes"]["exp"]), {64: 58, 594: 33, 1518: 9})
        self.assertEqual(mix["recipes"]["emix"], [64, 128, 256, 1024, 1518])

    def test_generated_pcaps(self):
        with tempfile.TemporaryDirectory() as work:
            old = os.getcwd()
            try:
                os.chdir(work)
                Path("smoke").mkdir()
                for name in ("wan", "lan"):
                    Path("smoke/policy-"+name).write_bytes(struct.pack("!4sI", b"GFW1", 2050)+bytes(104*2050))
                mix["prepare"]()
                for name, recipe in mix["recipes"].items():
                    for side in (0, 1):
                        data = Path(f"{name}-{side}.pcap").read_bytes()
                        pos = 24
                        for i, size in enumerate(recipe*(16 if name=="exp" else 64)):
                            actual, orig = struct.unpack_from("<II", data, pos+8)
                            self.assertEqual((actual, orig), (size-4, size-4))
                            p = data[pos+16:pos+16+actual]
                            self.assertEqual(mix["checksum"](p[14:34]), 0)
                            self.assertEqual(mix["checksum"](p[26:34]+b"\x00\x11"+p[38:40]+p[34:]), 0)
                            ports = (15000+i%64, 5001)
                            self.assertEqual(struct.unpack_from("!HH", p, 34), ports[::-1] if side else ports)
                            pos += 16+actual
                        self.assertEqual(pos, len(data))
            finally:
                os.chdir(old)

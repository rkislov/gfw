"""Check corpus, trace uniqueness and SID coverage before launching the VM."""
from collections import Counter
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class TestProfiles(unittest.TestCase):
    def test_isolated_corpora(self):
        describe = runpy.run_path(str(Path(__file__).with_name("trace.py")))["_packet"]
        for profile, rules, size, checked in (
                ("tcp", 4, 51, (33, 18)), ("markers", 3, 23, (11, 10)),
                ("full", 64, 10206, (105, 103)), ("mixed", 48, 10197, (108, 91))):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as work:
                env = {"GFW_SHADOW_PROFILE": profile, "GFW_SHADOW_RULES": str(rules)}
                with patch.dict(os.environ, env):
                    lab = runpy.run_path(str(Path(__file__).with_name("shadow-inline.py")))
                self.assertEqual(len(set(lab["SIDS"])), rules)
                self.assertEqual(len(lab["RULES"].splitlines()), rules)
                packets = lab["corpus"](Path(work))
                self.assertEqual(len(packets), size)
                originals = list(lab["frames"](packets))
                coverage, traces = Counter(), set()
                stream = lab["stream"]["cases"]() if lab["TCP_COUNT"] else []
                for pid, (ip, (reverse, frame, expected)) in enumerate(zip(packets, originals, strict=True), 1):
                    trace, ident, fields = describe(ip)
                    self.assertEqual(pid, ident)
                    traces.add(trace)
                    self.assertEqual(fields, tuple(expected[k] for k in ("src", "dst", "sport", "dport", "size")))
                    if pid <= lab["TCP_COUNT"]:
                        self.assertEqual(frame, stream[pid-1][1])
                    if expected["action"] != "drop":
                        coverage[reverse] += 1
                self.assertEqual(len(traces), size)
                self.assertEqual((coverage[False], coverage[True]), checked)
                self.assertEqual({sid for _, _, p in originals for sid in p["hits"]}, set(lab["SIDS"]))


if __name__ == "__main__":
    unittest.main()

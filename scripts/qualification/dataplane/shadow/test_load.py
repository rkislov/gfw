import os
from pathlib import Path
import runpy
import struct
import tempfile
import unittest


sampler = runpy.run_path(str(Path(__file__).parents[1] / "ndpi/load.py"))


class LoadTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.file = Path(root.name) / "sample"

    def test_isolated_db_bytes(self):
        read = sampler["cgroup_write"]
        self.assertIsNone(read(self.file))
        for bad in ("", "254:1 rios=1", "disk wbytes=9", "8:0 wbytes=-1", "8:0 wbytes=1 wbytes=2",
                    "8:0 wbytes=18446744073709551616", "7:1 wbytes=1\n7:1 wbytes=2"):
            self.file.write_text(bad)
            self.assertIsNone(read(self.file))
        self.file.write_text("254:0 rbytes=0 wbytes=3145728 wios=6\n7:0 wbytes=4096\n")
        self.assertEqual(read(self.file), {"254:0": 3145728, "7:0": 4096})

    def test_wal_device_sample(self):
        read = sampler["device_sample"]
        self.assertIsNone(read(self.file))
        for bad in ("", "1 2 3", "0 "*10+"-1", "0 "*10+"?"):
            self.file.write_text(bad)
            self.assertIsNone(read(self.file))
        self.file.write_text(" ".join(map(str, range(1, 18))))
        self.assertEqual(read(self.file), dict(writes=5, sectors=7, write_ms=8, inflight=9,
                                               busy_ms=10, weighted_ms=11))
        dev = self.file.stat().st_dev
        self.assertEqual(sampler["wal_device"](self.file).parent.name, f"{os.major(dev)}:{os.minor(dev)}")

    def test_partial_and_stale(self):
        audit = sampler["Audit"](self.file)
        self.file.write_bytes(b"log: direct rows=20 ram=3 wal=7 flight=0 elapsed_ms=1200 confirmed=10")
        self.assertIsNone(audit.sample(1))
        with self.file.open("ab") as f:
            f.write(b" workers=map[]\n")
        self.assertIsNone(audit.sample(2)["confirmed_s"])
        self.assertTrue(audit.sample(6)["stale"])
        with self.file.open("ab") as f:
            f.write(b"direct rows=50 ram=5 wal=8 flight=2 elapsed_ms=7100 confirmed=37\n")
        self.assertIsNone(audit.sample(7)["confirmed_s"])
        with self.file.open("ab") as f:
            f.write(b"log: direct drained elapsed_ms=8100 confirmed=50 peak_ram_rows=8\n")
        row = audit.sample(8)
        self.assertTrue(row["drained"])
        self.assertEqual((row["confirmed_s"], row["wal"], row["flight"]), (13, 0, 0))

    def test_memif_direction(self):
        page = [0]*512
        page[0], page[1], page[16], page[192], page[209] = 100, 8, 77, 1, 2
        self.file.write_bytes(struct.pack("=512Q", *page))
        self.assertIsNone(sampler["credits"](self.file))
        page[224] = 2
        self.file.write_bytes(struct.pack("=512Q", *page))
        self.assertEqual(sampler["credits"](self.file),
                         {"wan": {"rx": 108, "blocked": 1}, "lan": {"rx": 77, "blocked": 2}})

    def test_cpu_scaling_and_reuse(self):
        p = sampler["Process"](self.file)
        def stat(ticks, start):
            values = [0]*22
            values[0], values[11], values[19], values[21] = "S", ticks, start, 32
            self.file.write_text("250 (test ) task) " + " ".join(map(str, values)))
        stat(10, 4)
        self.assertIsNone(p.sample(10)["cpu_pct"])
        stat(10+2*p.ticks, 4)
        self.assertEqual(p.sample(11), {"cpu_pct": 200, "rss_kib": 32*os.sysconf("SC_PAGE_SIZE")//1024})
        stat(15, 5)
        self.assertIsNone(p.sample(12))

"""Offline schedstat tests. All /proc entries are synthetic temporary files."""
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


VPPWorkers = runpy.run_path(str(Path(__file__).parents[1] / "ndpi/load.py"))["VPPWorkers"]
A, B = VPPWorkers.names
EMPTY = {A: None, B: None}


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "250"
        self.worker = VPPWorkers(self.root)

    def task(self, tid=251, name=A, counts="100 200 3", start=500, state="R"):
        path = self.root / "task" / str(tid)
        path.mkdir(parents=True, exist_ok=True)
        fields = ["0"] * 22
        fields[0], fields[19] = state, str(start)
        (path / "stat").write_text(f"{tid} ({name}) " + " ".join(fields) + "\n")
        (path / "schedstat").write_text(counts + "\n")
        return path

    def test_native_includes_background_writer_only_when_requested(self):
        threads = VPPWorkers(self.root, native=True)
        for tid, name in enumerate(("gfw-wal", "gfw-insert-0", "gfw-insert-1"), 254):
            self.task(tid, name)
        self.assertEqual(self.worker.sample(1), EMPTY)
        threads.sample(1)
        self.task(254, "gfw-wal", "1000100 250000200 8")
        times = threads.sample(2)
        self.assertEqual(times["gfw-wal"]["wait_ms"], 250)
        self.assertEqual(times["gfw-insert-1"]["tid"], 256)
        self.assertEqual(self.worker.sample(2), EMPTY)

    def test_optional_second_encoder(self):
        threads = VPPWorkers(self.root, native=True, paired=True)
        self.task(761, "gfw-wal-pair")
        threads.sample(1)
        self.task(761, "gfw-wal-pair", "1000100 250000200 8")
        self.assertEqual(threads.sample(2)["gfw-wal-pair"]["wait_ms"], 250)
        self.assertNotIn("gfw-wal-pair", VPPWorkers(self.root, native=True).names)

    def test_only_workers_and_interval_scaling(self):
        self.task(250, A)  # process leader
        self.task(253, "vpp_wk_2")
        self.task(254, "other ) thread")
        self.task(251, A)
        self.task(252, B)
        reads = set()
        read = Path.read_bytes

        def track(path):
            if path.name == "schedstat":
                reads.add(path.parent.name)
            return read(path)

        with patch.object(Path, "read_bytes", track):
            self.assertEqual(self.worker.sample(1), EMPTY)
            self.task(251, A, "750000100 610000200 29")
            self.task(252, B)
            row = self.worker.sample(2.5)
        self.assertEqual(reads, {"251", "252"})
        self.assertEqual(row[A], dict(tid=251, interval_ms=1500, cpu_ms=750, cpu_pct=50, wait_ms=610))
        self.assertEqual(row[B], dict(tid=252, interval_ms=1500, cpu_ms=0, cpu_pct=0, wait_ms=0))

    def test_disappearance_and_restart(self):
        self.assertEqual(self.worker.sample(0), EMPTY)
        self.task()
        self.worker.sample(1)
        self.assertEqual(self.worker.sample(2, alive=False), EMPTY)
        self.assertEqual(self.worker.sample(3), EMPTY)
        self.task(start=600)
        self.assertEqual(self.worker.sample(4), EMPTY)
        self.task(start=600, state="Z")
        self.assertEqual(self.worker.sample(5), EMPTY)
        self.task(tid=252)
        self.assertEqual(self.worker.sample(6), EMPTY)
        self.assertEqual(self.worker.sample(7)[A]["tid"], 252)
        self.task(tid=252, name="exiting")
        self.task(tid=253)
        self.assertEqual(self.worker.sample(8), EMPTY)
        self.task(tid=254)
        self.assertEqual(self.worker.sample(9), EMPTY)
        self.task(tid=254, state="X")
        self.assertEqual(self.worker.sample(10), EMPTY)
        self.assertEqual(self.worker.sample(11)[A]["tid"], 253)

    def test_missing_and_invalid_counters(self):
        path = self.task()
        self.worker.sample(1)
        (path / "schedstat").unlink()
        self.assertEqual(self.worker.sample(2), EMPTY)
        for bad in ("", "1 2", "1 2 3 4", "0 0 0", "1 2 -1", "x 2 3", f"{1 << 64} 2 3"):
            with self.subTest(bad=bad):
                self.task(counts=bad)
                self.assertEqual(self.worker.sample(3), EMPTY)
        self.task()
        self.assertEqual(self.worker.sample(4), EMPTY)
        with patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.assertEqual(self.worker.sample(5), EMPTY)
        self.assertEqual(self.worker.sample(6), EMPTY)
        (path / "stat").write_bytes(b"partial")
        self.assertEqual(self.worker.sample(7), EMPTY)

    def test_wrap_and_time_gaps(self):
        for i in range(3):
            values = [100, 200, 3]
            values[i] = (1 << 64) - 1
            self.task(counts=" ".join(map(str, values)))
            self.assertEqual(self.worker.sample(i*2), EMPTY)
            self.task()
            self.assertEqual(self.worker.sample(i*2+1), EMPTY)
        self.assertEqual(self.worker.sample(5), EMPTY)
        self.assertEqual(self.worker.sample(10), EMPTY)
        self.assertEqual(self.worker.sample(11)[A]["cpu_ms"], 0)

    def test_identity_change_during_read(self):
        self.task()
        self.worker.sample(1)
        with patch.object(self.worker, "identity", side_effect=[(A, 251, 500), (A, 251, 600)]):
            self.assertEqual(self.worker.sample(2), EMPTY)
        self.assertEqual(self.worker.sample(3), EMPTY)


if __name__ == "__main__":
    unittest.main()

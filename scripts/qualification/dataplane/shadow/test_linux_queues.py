import os
import runpy
import struct
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ndpi = Path(__file__).resolve().parents[1]/"ndpi"
source = runpy.run_path(str(ndpi/"source.py"))
relay = runpy.run_path(str(ndpi/"relay.py"))


class LinuxQueues(unittest.TestCase):
    def test_socket_drops_by_inode(self):
        rows = [f"1: local peer 01 q t r uid timer {i} 2 ptr {drops}"
                for i, drops in [(11, 0), (12, 3), (13, 1674)]]
        self.assertEqual(source["socket_drops"]({"11", "12"}, rows), 3)
        for bad in (rows[:1], rows + rows[:1]):
            with self.assertRaises(source["GuardError"]):
                source["socket_drops"]({"11", "12"}, bad)

    def test_isolated_pair(self):
        with patch.dict(os.environ, GFW_LAB_PAIR="ubuntu-debian"):
            sender = runpy.run_path(str(ndpi/"source.py"))
            receiver = runpy.run_path(str(ndpi/"relay.py"))
        self.assertEqual(sender["LOCAL"], ("10.2.0.36", 41204))
        self.assertEqual(sender["LAB"], ("10.2.0.30", 41236))
        self.assertEqual(sender["LOCAL"], receiver["PEER"])
        self.assertEqual(sender["LAB"], receiver["LOCAL"])
        self.assertEqual(receiver["NIC"], "eth2")
        with patch.dict(os.environ, GFW_LAB_PAIR="debian-typo"):
            for file in ("source.py", "relay.py"):
                with self.assertRaises(ValueError):
                    runpy.run_path(str(ndpi/file))

    def test_gateway_to_debian_keeps_production_guard(self):
        with patch.dict(os.environ, GFW_LAB_PAIR="gateway-debian"):
            sender = runpy.run_path(str(ndpi/"source.py"))
            receiver = runpy.run_path(str(ndpi/"relay.py"))
        self.assertFalse(sender["TEST_PAIR"])
        self.assertEqual(sender["LOCAL"], ("10.2.0.4", 41204))
        self.assertEqual(sender["LAB"], ("10.2.0.30", 41236))
        self.assertEqual(sender["LOCAL"], receiver["PEER"])
        self.assertEqual(sender["LAB"], receiver["LOCAL"])
        self.assertEqual(receiver["NIC"], "eth2")

    def test_routed_source(self):
        with patch.dict(os.environ, GFW_LAB_LCP="1"):
            correct = runpy.run_path(str(ndpi/"direct.py"))["valid_source"]
        self.assertTrue(correct(("10.50.0.2", 8044), 8044))
        self.assertFalse(correct(("10.50.0.2", 8045), 8044))
        self.assertFalse(correct(("10.2.0.4", 8044), 8044))

    def test_credit(self):
        cost = source["BITS"]*1000
        credit = source["pacing_credit"]
        # A long stall can't result in more than two immediately due batches.
        self.assertEqual(credit(0, 1000000000, 1000), 16*cost)
        self.assertEqual(credit(16*cost, 1000000000, 1000), 16*cost)
        self.assertEqual(credit(cost, 0, 250), cost)
        self.assertLess(credit(0, 10000, 1000), cost)
        self.assertGreaterEqual(credit(0, 11424, 1000), cost)

    def test_attributes(self):
        attr = struct.pack("=HHQ", 12, 8, 999)
        packet = struct.pack("=IHHIIBBH", 32, 45, 2, 12, 0, 12, 1, 0)+attr
        end = struct.pack("=IHHIIi", 20, 3, 2, 12, 0, 0)
        sk = Mock()

        def read(buf):
            sk.recvmsg.return_value = (buf, [], 0, (0, 0))
            return list(relay["netdev_get"](sk, 45, 12, b"", True))

        self.assertEqual(read(packet+end), [{8: 999}])
        for bad in (packet[:-1], b"\0"*16, packet[:6]+b"\x12\0"+packet[8:],
                    packet[:20]+b"\x0d"+packet[21:]):
            with self.assertRaises(ValueError):
                read(bad)
        with self.assertRaises(OSError):
            read(end[:-4]+struct.pack("=i", -95))

    def test_reset(self):
        before = ({0: [1, 0, 0]}, {"tx0": 4})
        delta = relay["kernel_delta"]
        for after in ({"tx0": 3}, {"tx1": 8}, {"tx0": 5, "tx1": 0}):
            with self.assertRaises(ValueError):
                delta(before, (before[0], after))
        self.assertIn("tx0=2 ", delta(before, (before[0], {"tx0": 6})))


if __name__ == "__main__":
    unittest.main()

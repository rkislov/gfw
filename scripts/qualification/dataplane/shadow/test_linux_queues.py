import json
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
    def test_native_gateway_only(self):
        opts = dict(GFW_LAB_PAIR="gateway-debian", GFW_SOURCE_PACED="1",
                    GFW_SOURCE_GSO="0", GFW_SOURCE_NATIVE="1")
        with patch.dict(os.environ, opts):
            sender = runpy.run_path(str(ndpi/"source.py"))
            for profile in (None, (100, 5), (500, 2), (1000, 5), (1000, 30)):
                self.assertTrue(sender["native_mode"](4, profile))
            for lanes, profile in ((1, (100, 5)), (4, (1000, 60)), (4, (1000, 1))):
                with self.assertRaises(sender["GuardError"]):
                    sender["native_mode"](lanes, profile)
            for bad in (dict(GFW_LAB_PAIR="default"), dict(GFW_LAB_PAIR="ubuntu-debian"),
                        dict(GFW_SOURCE_PACED="0"), dict(GFW_SOURCE_GSO="4"), dict(GFW_SOURCE_NATIVE="2")):
                with patch.dict(os.environ, bad):
                    other = runpy.run_path(str(ndpi/"source.py"))
                    with self.assertRaises(other["GuardError"]):
                        other["native_mode"](4)

    def test_external_segmented_datagrams(self):
        tag = b'123400ab'
        sock = Mock()
        buffers = [source["dns"](tag, False) for _ in range(8)]
        for start, n in [(0, 4), (12, 4), (16, 4), (64, 4), (72, 8), (437672, 3), (2626048, 2)]:
            sock.sendmsg.return_value = n * 1400
            source["segmented_send"](sock, buffers, start, n)
            parts, ctl = sock.sendmsg.call_args.args
            self.assertEqual(len(parts), n)
            self.assertEqual(ctl, [(17, 103, struct.pack("=H", 1400))])
            for i, p in enumerate(parts):
                expected = source["dns"](tag, False)
                source["stamp"](expected, start+i)
                self.assertEqual(p, expected)
        for start, n in [(15, 2), (60, 5), (0, 0), (0, 4)]:
            with self.assertRaises(source["GuardError"]):
                sock.sendmsg.return_value = 1400
                source["segmented_send"](sock, buffers, start, n)

    def test_batch_keeps_gateway_limits(self):
        with patch.dict(os.environ, GFW_LAB_PAIR="gateway-debian", GFW_SOURCE_PACED="1", GFW_SOURCE_GSO="8"):
            sender = runpy.run_path(str(ndpi/"source.py"))
            self.assertEqual(sender["source_group"](1000, 30, 4), 8)
            for args in ((1000, 60, 4), (1000, 30, 1), (250, 5, 4)):
                with self.assertRaises(sender["GuardError"]):
                    sender["source_group"](*args)
            for patch_ in ({"GFW_SOURCE_GSO": "16"}, {"GFW_SOURCE_PACED": "0"}):
                with patch.dict(os.environ, **patch_), self.assertRaises(sender["GuardError"]):
                    sender["source_group"](1000, 30, 4)

    def test_combine_only_due_datagrams_with_same_socket(self):
        for start in range(0, 256, 4):
            for available in range(9):
                self.assertEqual(source["combine_groups"](start, start+available),
                                 available == 8 and start//16 == (start+7)//16)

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

    def test_paired_tx_scope(self):
        with patch.dict(os.environ, GFW_LAB_PAIR="gateway-debian"):
            receiver = runpy.run_path(str(ndpi/"relay.py"))
        env = dict(GFW_DIRECT_LAB="1", GFW_LAB_REMOTE="1", GFW_AUDIT_LAB="isolated",
                   GFW_LAB_NATIVE="1", GFW_LAB_IDENTITY="1", GFW_LAB_WAL="sendfile",
                   GFW_LAB_TX_WORKER="both", GFW_LAB_PAIR="1", GFW_LAB_L7_COMPARE="1",
                   GFW_LAB_HOST="8", GFW_LAB_URI="1", GFW_LAB_WAL_SPREAD="storage")
        def verify(**changes):
            settings = [f"{k}={v}" for k, v in {**env, **changes}.items()]
            info = dict(Id="a"*64, Name=receiver["NAME"], State={"Running": True}, Config={"Env": settings})
            with patch("subprocess.check_output", return_value=json.dumps([info])):
                return receiver["container"]()
        self.assertEqual(verify(), ("a"*64, True))
        for key in ("GFW_LAB_IDENTITY", "GFW_LAB_HOST", "GFW_LAB_URI", "GFW_LAB_L7_COMPARE",
                    "GFW_LAB_WAL_SPREAD", "GFW_LAB_REMOTE", "GFW_AUDIT_LAB"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(**{key: "0"})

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
